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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29f5db460c284d608a4f2b18251016b8b6d08c772930f9e8af9119487bc587cf","unstructured":"no"} */ /// State schema version
    pub version: u32,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"dab001ff6293c6b1c401d63a8a8c76739e1044a495659c4e0b8dab2dc5616c46","unstructured":"yes"} */ /// Timestamp of when this state was captured
    pub captured_at: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2982","chunk_sha256":"041df0ac1da4df55355e3b4282cd8101c18c8bbbe388c49ed28ddc776d2469a4","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"91b07d285a0d1b9d1f429ba45b15ebbe05a433555e3ebe955cb3d96f63a9045b","unstructured":"yes"} */ /// Hostname
    pub hostname: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_3","chunk_sha256":"b9206a86ea0edcbfec5c8179079558d49e8927a46cfdb0cc8fa15fec6ccc74d4","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"64989c83c10d5c5051ddf86ec3cd80ba61674d86d6651be5ecc777a21a4fe332","unstructured":"yes"} */ /// System information
    pub system: SystemInfo,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c05ccf78b01bfda73c4b7cea_structured-v3_1","chunk_sha256":"126762ba732dceab30255f3ae5e95c33a2c418f63a73f6d561a5f25a9416780b","source_sha256":"a5ab3da3d55d11fb1c0546fd8b9216f4e26ee4bd2dbc7907794874c45c7e496e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/governed_folders/good_instance_with_version/network.md","version_id":"ver_c05ccf78b01bfda73c4b7cea"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b1ad655f61da6c812a6344ee8fc5a228d1e2c695394281a0cf262b32d2ba189a","unstructured":"yes"} */ /// Network configuration
    pub network: NetworkState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b52c6fa36c20bbbabf8f587ab6a567d82b7c3753809b35a0cbf5addf6c3db3d0","unstructured":"yes"} */ /// Systemd services
    pub services: Vec<ServiceState>,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"43b7738d55e99c6b2ef476aa5e5e354105a89712f2568e30489e42f0817adabd","unstructured":"yes"} */ /// Installed packages
    pub packages: Vec<PackageInfo>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"895103ae8163ea4807d8d5d25ae7a2988aa581a35cc8a995b649aaf848b512df","unstructured":"yes"} */ /// User accounts
    pub users: Vec<UserInfo>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d2fbe4c7c2d672791066085f7da4e40b07e306053e83e499588b773c8ea8862","unstructured":"yes"} */ /// Storage mounts
    pub storage: StorageState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6ecc22bb140868fe1b24cf231593be66d30f7ae7b3c25fe32c8c81533edd77fe","unstructured":"yes"} */ /// Container state (Incus instances)
    pub containers: ContainerState,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"531957441294422afc3cb1861b019ee806cd98bc40010b25ef17a66561f47846","unstructured":"yes"} */ /// Plugin-specific state (aggregated from all plugins)
    pub plugins: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SystemInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0af590c0bd0f9d25a2c968aa9bb8a18d46f65f988cb183a0247666b244275fc0","unstructured":"yes"} */ pub kernel_version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ae7162e03adef60bd7e3d254c7aed87af63709c9c566d93cedbd4c3608af76c2","unstructured":"yes"} */ pub os_release: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_422","chunk_sha256":"e721e39649fa59b49d0a389331a3f34c7bbd5db4f66a5b1ed5f9fac0b42deb83","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"338e435b4cd34bf4dcf2cf32f4d34ac3e0f4901425e826804a00c73ed789a253","unstructured":"yes"} */ pub timezone: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f709f9a7397aba31af7d8fac9aa902c9f04daaf8e001e59b395abb7a31c4f149","unstructured":"yes"} */ pub locale: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f698826d212ba392f93c8c319c0f0d5a1255fdedeac114dcfb1e223a7ff13d2e","unstructured":"no"} */ pub uptime_seconds: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetworkState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6820794b4094163fdab6228d6d1c82bdd8b0785350078e79c753724e98eb902b","unstructured":"yes"} */ pub interfaces: Vec<InterfaceInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95ff0c753f97d686896896fdac4c50fd9bddcb9b8f81a1318405667d3467abbf","unstructured":"yes"} */ pub routes: Vec<RouteInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f99c11d5214c6b12cba2d7274da9e4d1d987194348df0b337c7ccec6eaab529","unstructured":"yes"} */ pub dns_servers: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43b6e1b71b4c40653b310ed4375df5fc810e037ed68759154f3f78cd98abf51c","unstructured":"yes"} */ pub bridges: Vec<BridgeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InterfaceInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08532c52838693b241707ab777fb74ea5abf082d18c84306348dcef1cc0c7656","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d92101f101357f92286344cdb7b86b07d75ee22c36ce978da96eb972d8ef9153","unstructured":"yes"} */ pub mac: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da974643ae2520c02132bbfbe8769272d3c93f5c2e209214616d29c758948f0c","unstructured":"yes"} */ pub addresses: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9f4f13f511757a88fee76088db41a1ba34757cbc503db0bdd88c4fdb4f586140","unstructured":"yes"} */ pub state: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1bc3d54480961b5ff165ce4fd4f3a97b6d8fcedb0c9cfd8266bc1cd05b31f08e","unstructured":"no"} */ pub mtu: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RouteInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5663aac87156f2c06a240394bf5244432c0a6b1b6bd21c45504baa7957089419","unstructured":"yes"} */ pub destination: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"201df8994cc7bfcd52ff760d9170c4cc8d9a0d2537199a5c39efe47773f66d19","unstructured":"yes"} */ pub gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"859bf3fe6cf6917405446ea7cfc84c6460f6c5e8db59f6103edcfa7371ca070a","unstructured":"yes"} */ pub interface: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf7e8ffb4c5e538adaf6883b7f86635eb0bcd53371652640b4bc34323750529f","unstructured":"no"} */ pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BridgeInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fb6f22460e5e72b49f4f9522ae7a0784bf4acb33d56b8fb8ae86d1c0b657cb6d","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c9f89f411ea6e21169cf7dad9b3184aa7d30e3d77edda77df6a2901c7d6b0853","unstructured":"yes"} */ pub ports: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66326b685fb00ae33495025522c0662fb059ee3a1ec9721574a742b192ad0e51","unstructured":"yes"} */ pub bridge_type: String, // "linux" or "ovs"
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServiceState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"74d9e7b524196ff05695d186472e2d86acc077e90cbc5304ec64a8f28ee7afab","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"527fa658b6f6859742beebc613b4f2637b5bda6c29e157419d0ed58f988300a0","unstructured":"no"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f252a74c035fa9913d4baecbd8f40426f934c02793384eb1fc232f4683cd9a0e","unstructured":"no"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d63b2d539465eabac394c180213e8e7d19309a268c3c971b6e5ae28ce0b10757","unstructured":"yes"} */ pub unit_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PackageInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fa8afdd446d6ee77af9454e53fd29d9d00214ff0407b09dd03a8cdf6649ba33","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"444e9be1e0a2bf16a7d24ad959cbd88165b4d4555126a5f135566d2071420c79","unstructured":"yes"} */ pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fd6e9eb8d7dc799ad6a29f036524dedc9c99768133b2069770a455d5187dfc5","unstructured":"yes"} */ pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UserInfo {
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"c0225deebd01394cf198fd8e5946295398b994f6ec6f6798569041e8d7464fd9","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48525e01a223952358916a967de132efcb76a102a8197fc55174f325f7cef789","unstructured":"unresolved"} */ pub uid: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc6bb6781ed5297310f1a4565f010b42b9731861edcecffb40a6c9ce36302933","unstructured":"unresolved"} */ pub gid: u32,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e252fc0af969cab0a285d0615d5447e097e10ce38482e619335b483745f8398b","unstructured":"yes"} */ pub home: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dd631e1533e939ccdb19975f9b95452bbfecda900151a37070d4e44f56db713","unstructured":"yes"} */ pub shell: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d0ecb282e42520cd5e08e0dc5231fd2629ce95fecf83eaea2c66ef1597eee49","unstructured":"yes"} */ pub groups: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StorageState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"549bcc0c11ce95b684a2bd40887ca4469fce3ba75b97e3ed2a588f226d956fef","unstructured":"yes"} */ pub mounts: Vec<MountInfo>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"14b2cb2988e4fdcf14d7c1b22d76495073f917711203ed2c4c06d9db1cb1a86b","unstructured":"yes"} */ pub block_devices: Vec<BlockDeviceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MountInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e90dd1b54d7dd67f0f87044a1128b64e2398bcf83b65541d3f73922d4222c494","unstructured":"yes"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b9167cf806915153362a5df01321aae4e8778a11bff4df1b47dfcb67bf23028","unstructured":"yes"} */ pub target: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6b7e1b2699e14003ed79e2c4ea7b5d16f074dd338e4365d782ce644916f7b6fa","unstructured":"yes"} */ pub fstype: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be1a876ff28f426fa037f5eed305eaf5cf27c7c0eacc3126988f785a88a6d9ca","unstructured":"yes"} */ pub options: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BlockDeviceInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abd2d1771643223617ea68a446b8b38ad67db47d23882c3a8590b2b0530a2d1b","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"25e9bf23a452204617984f8d882c23826bc6d098babd1f67c68b22d77f193fd9","unstructured":"no"} */ pub size_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adde13ef4146be78f69516a42d7e0fed039c8022adbdc7a7f6c194e87d6ee24e","unstructured":"yes"} */ pub fstype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"adba2782baca0d0be16ae3168a18751ff44fe12173136534eb8898c71a3d7d35","unstructured":"yes"} */ pub mountpoint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContainerState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_908","chunk_sha256":"09a4ce59083a635fb5b6bfd99f13cc24f89d7130d3345b525388cc6aeb71d4b6","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"68f45c3a9a70c08b268f7f911a454802d105c97a4eea0064932771563e19e090","unstructured":"yes"} */ /// Incus instances, read from the incus plugin's present state.
    pub instances: Vec<ContainerInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ContainerInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8fe8ef84d8ac7067f55e35576f8add9a8d06045a6379f6f98218fd75f2634a1b","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"60b7c012c65abdeff0dee174006b5562e9b7cd80f2010a3fe49b80404cce50d1","unstructured":"unresolved"} */ /// "Running", "Stopped", "Frozen" -- as Incus reports it.
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea2ab61a43cb21d1fec4482a57635ce03f9fa5868567550b163feb31c1b32dd9","unstructured":"yes"} */ /// "container" or "virtual-machine".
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
"group#29f5db460c284d608a4f2b18251016b8b6d08c772930f9e8af9119487bc587cf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29f5db460c284d608a4f2b18251016b8b6d08c772930f9e8af9119487bc587cf","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/properties/version","state#/fields/version"]},
"group#dab001ff6293c6b1c401d63a8a8c76739e1044a495659c4e0b8dab2dc5616c46":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"dab001ff6293c6b1c401d63a8a8c76739e1044a495659c4e0b8dab2dc5616c46","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/captured_at","state#/fields/captured_at"]},
"group#91b07d285a0d1b9d1f429ba45b15ebbe05a433555e3ebe955cb3d96f63a9045b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_2982","chunk_sha256":"041df0ac1da4df55355e3b4282cd8101c18c8bbbe388c49ed28ddc776d2469a4","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"91b07d285a0d1b9d1f429ba45b15ebbe05a433555e3ebe955cb3d96f63a9045b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/hostname","state#/fields/hostname"]},
"group#64989c83c10d5c5051ddf86ec3cd80ba61674d86d6651be5ecc777a21a4fe332":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_3","chunk_sha256":"b9206a86ea0edcbfec5c8179079558d49e8927a46cfdb0cc8fa15fec6ccc74d4","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"64989c83c10d5c5051ddf86ec3cd80ba61674d86d6651be5ecc777a21a4fe332","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/system","state#/fields/system"]},
"group#b1ad655f61da6c812a6344ee8fc5a228d1e2c695394281a0cf262b32d2ba189a":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c05ccf78b01bfda73c4b7cea_structured-v3_1","chunk_sha256":"126762ba732dceab30255f3ae5e95c33a2c418f63a73f6d561a5f25a9416780b","source_sha256":"a5ab3da3d55d11fb1c0546fd8b9216f4e26ee4bd2dbc7907794874c45c7e496e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/tests/data/author/governed_folders/good_instance_with_version/network.md","version_id":"ver_c05ccf78b01bfda73c4b7cea"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b1ad655f61da6c812a6344ee8fc5a228d1e2c695394281a0cf262b32d2ba189a","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/network","state#/fields/network"]},
"group#b52c6fa36c20bbbabf8f587ab6a567d82b7c3753809b35a0cbf5addf6c3db3d0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b52c6fa36c20bbbabf8f587ab6a567d82b7c3753809b35a0cbf5addf6c3db3d0","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/services","state#/fields/services"]},
"group#43b7738d55e99c6b2ef476aa5e5e354105a89712f2568e30489e42f0817adabd":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"43b7738d55e99c6b2ef476aa5e5e354105a89712f2568e30489e42f0817adabd","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/packages","state#/fields/packages"]},
"group#895103ae8163ea4807d8d5d25ae7a2988aa581a35cc8a995b649aaf848b512df":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"895103ae8163ea4807d8d5d25ae7a2988aa581a35cc8a995b649aaf848b512df","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/users","state#/fields/users"]},
"group#9d2fbe4c7c2d672791066085f7da4e40b07e306053e83e499588b773c8ea8862":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d2fbe4c7c2d672791066085f7da4e40b07e306053e83e499588b773c8ea8862","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/storage","state#/fields/storage"]},
"group#6ecc22bb140868fe1b24cf231593be66d30f7ae7b3c25fe32c8c81533edd77fe":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6ecc22bb140868fe1b24cf231593be66d30f7ae7b3c25fe32c8c81533edd77fe","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/containers","state#/fields/containers"]},
"group#531957441294422afc3cb1861b019ee806cd98bc40010b25ef17a66561f47846":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"531957441294422afc3cb1861b019ee806cd98bc40010b25ef17a66561f47846","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/plugins","state#/fields/plugins"]},
"group#0af590c0bd0f9d25a2c968aa9bb8a18d46f65f988cb183a0247666b244275fc0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0af590c0bd0f9d25a2c968aa9bb8a18d46f65f988cb183a0247666b244275fc0","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/kernel_version"]},
"group#ae7162e03adef60bd7e3d254c7aed87af63709c9c566d93cedbd4c3608af76c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ae7162e03adef60bd7e3d254c7aed87af63709c9c566d93cedbd4c3608af76c2","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/os_release"]},
"group#338e435b4cd34bf4dcf2cf32f4d34ac3e0f4901425e826804a00c73ed789a253":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_422","chunk_sha256":"e721e39649fa59b49d0a389331a3f34c7bbd5db4f66a5b1ed5f9fac0b42deb83","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"338e435b4cd34bf4dcf2cf32f4d34ac3e0f4901425e826804a00c73ed789a253","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/timezone"]},
"group#f709f9a7397aba31af7d8fac9aa902c9f04daaf8e001e59b395abb7a31c4f149":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f709f9a7397aba31af7d8fac9aa902c9f04daaf8e001e59b395abb7a31c4f149","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/locale"]},
"group#f698826d212ba392f93c8c319c0f0d5a1255fdedeac114dcfb1e223a7ff13d2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f698826d212ba392f93c8c319c0f0d5a1255fdedeac114dcfb1e223a7ff13d2e","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo/properties/uptime_seconds"]},
"group#6820794b4094163fdab6228d6d1c82bdd8b0785350078e79c753724e98eb902b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6820794b4094163fdab6228d6d1c82bdd8b0785350078e79c753724e98eb902b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/interfaces"]},
"group#95ff0c753f97d686896896fdac4c50fd9bddcb9b8f81a1318405667d3467abbf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95ff0c753f97d686896896fdac4c50fd9bddcb9b8f81a1318405667d3467abbf","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/routes"]},
"group#7f99c11d5214c6b12cba2d7274da9e4d1d987194348df0b337c7ccec6eaab529":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f99c11d5214c6b12cba2d7274da9e4d1d987194348df0b337c7ccec6eaab529","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/dns_servers"]},
"group#43b6e1b71b4c40653b310ed4375df5fc810e037ed68759154f3f78cd98abf51c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43b6e1b71b4c40653b310ed4375df5fc810e037ed68759154f3f78cd98abf51c","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/bridges"]},
"group#08532c52838693b241707ab777fb74ea5abf082d18c84306348dcef1cc0c7656":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08532c52838693b241707ab777fb74ea5abf082d18c84306348dcef1cc0c7656","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/name"]},
"group#d92101f101357f92286344cdb7b86b07d75ee22c36ce978da96eb972d8ef9153":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d92101f101357f92286344cdb7b86b07d75ee22c36ce978da96eb972d8ef9153","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/mac"]},
"group#da974643ae2520c02132bbfbe8769272d3c93f5c2e209214616d29c758948f0c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da974643ae2520c02132bbfbe8769272d3c93f5c2e209214616d29c758948f0c","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/addresses"]},
"group#9f4f13f511757a88fee76088db41a1ba34757cbc503db0bdd88c4fdb4f586140":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9f4f13f511757a88fee76088db41a1ba34757cbc503db0bdd88c4fdb4f586140","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/state"]},
"group#1bc3d54480961b5ff165ce4fd4f3a97b6d8fcedb0c9cfd8266bc1cd05b31f08e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1bc3d54480961b5ff165ce4fd4f3a97b6d8fcedb0c9cfd8266bc1cd05b31f08e","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/mtu"]},
"group#5663aac87156f2c06a240394bf5244432c0a6b1b6bd21c45504baa7957089419":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5663aac87156f2c06a240394bf5244432c0a6b1b6bd21c45504baa7957089419","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/destination"]},
"group#201df8994cc7bfcd52ff760d9170c4cc8d9a0d2537199a5c39efe47773f66d19":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"201df8994cc7bfcd52ff760d9170c4cc8d9a0d2537199a5c39efe47773f66d19","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/gateway"]},
"group#859bf3fe6cf6917405446ea7cfc84c6460f6c5e8db59f6103edcfa7371ca070a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"859bf3fe6cf6917405446ea7cfc84c6460f6c5e8db59f6103edcfa7371ca070a","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/interface"]},
"group#cf7e8ffb4c5e538adaf6883b7f86635eb0bcd53371652640b4bc34323750529f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf7e8ffb4c5e538adaf6883b7f86635eb0bcd53371652640b4bc34323750529f","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo/properties/metric"]},
"group#fb6f22460e5e72b49f4f9522ae7a0784bf4acb33d56b8fb8ae86d1c0b657cb6d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fb6f22460e5e72b49f4f9522ae7a0784bf4acb33d56b8fb8ae86d1c0b657cb6d","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/name"]},
"group#c9f89f411ea6e21169cf7dad9b3184aa7d30e3d77edda77df6a2901c7d6b0853":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c9f89f411ea6e21169cf7dad9b3184aa7d30e3d77edda77df6a2901c7d6b0853","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/ports"]},
"group#66326b685fb00ae33495025522c0662fb059ee3a1ec9721574a742b192ad0e51":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66326b685fb00ae33495025522c0662fb059ee3a1ec9721574a742b192ad0e51","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/bridge_type"]},
"group#74d9e7b524196ff05695d186472e2d86acc077e90cbc5304ec64a8f28ee7afab":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"74d9e7b524196ff05695d186472e2d86acc077e90cbc5304ec64a8f28ee7afab","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/name"]},
"group#527fa658b6f6859742beebc613b4f2637b5bda6c29e157419d0ed58f988300a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"527fa658b6f6859742beebc613b4f2637b5bda6c29e157419d0ed58f988300a0","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/enabled"]},
"group#f252a74c035fa9913d4baecbd8f40426f934c02793384eb1fc232f4683cd9a0e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f252a74c035fa9913d4baecbd8f40426f934c02793384eb1fc232f4683cd9a0e","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/running"]},
"group#d63b2d539465eabac394c180213e8e7d19309a268c3c971b6e5ae28ce0b10757":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d63b2d539465eabac394c180213e8e7d19309a268c3c971b6e5ae28ce0b10757","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState/properties/unit_type"]},
"group#7fa8afdd446d6ee77af9454e53fd29d9d00214ff0407b09dd03a8cdf6649ba33":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fa8afdd446d6ee77af9454e53fd29d9d00214ff0407b09dd03a8cdf6649ba33","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/name"]},
"group#444e9be1e0a2bf16a7d24ad959cbd88165b4d4555126a5f135566d2071420c79":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"444e9be1e0a2bf16a7d24ad959cbd88165b4d4555126a5f135566d2071420c79","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/version"]},
"group#4fd6e9eb8d7dc799ad6a29f036524dedc9c99768133b2069770a455d5187dfc5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fd6e9eb8d7dc799ad6a29f036524dedc9c99768133b2069770a455d5187dfc5","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo/properties/arch"]},
"group#c0225deebd01394cf198fd8e5946295398b994f6ec6f6798569041e8d7464fd9":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"c0225deebd01394cf198fd8e5946295398b994f6ec6f6798569041e8d7464fd9","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/name"]},
"group#48525e01a223952358916a967de132efcb76a102a8197fc55174f325f7cef789":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48525e01a223952358916a967de132efcb76a102a8197fc55174f325f7cef789","unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/uid"]},
"group#fc6bb6781ed5297310f1a4565f010b42b9731861edcecffb40a6c9ce36302933":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc6bb6781ed5297310f1a4565f010b42b9731861edcecffb40a6c9ce36302933","unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/gid"]},
"group#e252fc0af969cab0a285d0615d5447e097e10ce38482e619335b483745f8398b":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e252fc0af969cab0a285d0615d5447e097e10ce38482e619335b483745f8398b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/home"]},
"group#3dd631e1533e939ccdb19975f9b95452bbfecda900151a37070d4e44f56db713":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dd631e1533e939ccdb19975f9b95452bbfecda900151a37070d4e44f56db713","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/shell"]},
"group#8d0ecb282e42520cd5e08e0dc5231fd2629ce95fecf83eaea2c66ef1597eee49":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d0ecb282e42520cd5e08e0dc5231fd2629ce95fecf83eaea2c66ef1597eee49","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/groups"]},
"group#549bcc0c11ce95b684a2bd40887ca4469fce3ba75b97e3ed2a588f226d956fef":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"549bcc0c11ce95b684a2bd40887ca4469fce3ba75b97e3ed2a588f226d956fef","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/mounts"]},
"group#14b2cb2988e4fdcf14d7c1b22d76495073f917711203ed2c4c06d9db1cb1a86b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"14b2cb2988e4fdcf14d7c1b22d76495073f917711203ed2c4c06d9db1cb1a86b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/block_devices"]},
"group#e90dd1b54d7dd67f0f87044a1128b64e2398bcf83b65541d3f73922d4222c494":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e90dd1b54d7dd67f0f87044a1128b64e2398bcf83b65541d3f73922d4222c494","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/source"]},
"group#3b9167cf806915153362a5df01321aae4e8778a11bff4df1b47dfcb67bf23028":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b9167cf806915153362a5df01321aae4e8778a11bff4df1b47dfcb67bf23028","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/target"]},
"group#6b7e1b2699e14003ed79e2c4ea7b5d16f074dd338e4365d782ce644916f7b6fa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6b7e1b2699e14003ed79e2c4ea7b5d16f074dd338e4365d782ce644916f7b6fa","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/fstype"]},
"group#be1a876ff28f426fa037f5eed305eaf5cf27c7c0eacc3126988f785a88a6d9ca":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be1a876ff28f426fa037f5eed305eaf5cf27c7c0eacc3126988f785a88a6d9ca","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo/properties/options"]},
"group#abd2d1771643223617ea68a446b8b38ad67db47d23882c3a8590b2b0530a2d1b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abd2d1771643223617ea68a446b8b38ad67db47d23882c3a8590b2b0530a2d1b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/name"]},
"group#25e9bf23a452204617984f8d882c23826bc6d098babd1f67c68b22d77f193fd9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"25e9bf23a452204617984f8d882c23826bc6d098babd1f67c68b22d77f193fd9","unstructured":"no","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/size_bytes"]},
"group#adde13ef4146be78f69516a42d7e0fed039c8022adbdc7a7f6c194e87d6ee24e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adde13ef4146be78f69516a42d7e0fed039c8022adbdc7a7f6c194e87d6ee24e","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/fstype"]},
"group#adba2782baca0d0be16ae3168a18751ff44fe12173136534eb8898c71a3d7d35":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"adba2782baca0d0be16ae3168a18751ff44fe12173136534eb8898c71a3d7d35","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo/properties/mountpoint"]},
"group#68f45c3a9a70c08b268f7f911a454802d105c97a4eea0064932771563e19e090":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_908","chunk_sha256":"09a4ce59083a635fb5b6bfd99f13cc24f89d7130d3345b525388cc6aeb71d4b6","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"68f45c3a9a70c08b268f7f911a454802d105c97a4eea0064932771563e19e090","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState/properties/instances","state#/fields/containers/field_type/object/instances"]},
"group#8fe8ef84d8ac7067f55e35576f8add9a8d06045a6379f6f98218fd75f2634a1b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8fe8ef84d8ac7067f55e35576f8add9a8d06045a6379f6f98218fd75f2634a1b","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/name"]},
"group#60b7c012c65abdeff0dee174006b5562e9b7cd80f2010a3fe49b80404cce50d1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"60b7c012c65abdeff0dee174006b5562e9b7cd80f2010a3fe49b80404cce50d1","unstructured":"unresolved","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/status","state#/fields/containers/field_type/object/instances/field_type/array/object/status"]},
"group#ea2ab61a43cb21d1fec4482a57635ce03f9fa5868567550b163feb31c1b32dd9":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea2ab61a43cb21d1fec4482a57635ce03f9fa5868567550b163feb31c1b32dd9","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo/properties/type","state#/fields/containers/field_type/object/instances/field_type/array/object/type"]},
"group#657bea56ce214ae4681521ea60609dea8d7e8bf09e9ea48ba40027d434e11abc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"657bea56ce214ae4681521ea60609dea8d7e8bf09e9ea48ba40027d434e11abc","unstructured":"yes","targets":["state#/fields/containers/field_type/object/instances/field_type/array"]},
"group#299cfc282297308ad64fb6088f4aed3056f6bc92f863c9bc76b4b5b893efb434":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"299cfc282297308ad64fb6088f4aed3056f6bc92f863c9bc76b4b5b893efb434","unstructured":"yes","targets":["state#/fields/containers/field_type/object/instances/field_type/array/object/name"]},
"group#9758abc26f57ddc9522d3c5cb61784fe6cf389acd4c40965ea16d5671020fe6b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9758abc26f57ddc9522d3c5cb61784fe6cf389acd4c40965ea16d5671020fe6b","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges"]},
"group#52fb9e5751ffbba0ea058dde036c2187824aa5adc3f3b42cac54ae298f0eb86e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52fb9e5751ffbba0ea058dde036c2187824aa5adc3f3b42cac54ae298f0eb86e","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array"]},
"group#1d2e2e23dafeff2c8d816064ca512e8816ed4dea665effbd9028e1af2fc17b1b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d2e2e23dafeff2c8d816064ca512e8816ed4dea665effbd9028e1af2fc17b1b","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/bridge_type"]},
"group#5dd273075825077b2133a05eef3e518dc3fd3fafa6a5a39f8d23d3c98e266378":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5dd273075825077b2133a05eef3e518dc3fd3fafa6a5a39f8d23d3c98e266378","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/name"]},
"group#ef318931fdfc0e852155ef169e1737a30516e4da36674a3299488c56fd1f1a94":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_181a908a11f5e03c7d8377c4_structured-v2_756","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"c28e597a497cabf1f8715e91e3d33d1aefbca92d4598ec83b8e40e383cd518e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_181a908a11f5e03c7d8377c4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"ef318931fdfc0e852155ef169e1737a30516e4da36674a3299488c56fd1f1a94","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/ports"]},
"group#a16061dcd7f6b667b54b925e6c95c232bb0d20029926bb366ad88aa97fecade2":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_536","chunk_sha256":"259a637cce8e62190390b1e289138e71d3100a099a0794c0bbdcd85eb26833dc","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"a16061dcd7f6b667b54b925e6c95c232bb0d20029926bb366ad88aa97fecade2","unstructured":"yes","targets":["state#/fields/network/field_type/object/bridges/field_type/array/object/ports/field_type/array"]},
"group#146c7b23aef0d8b4111579ac52545235557be98314d475d9ec132169f0e1fd65":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_2430","chunk_sha256":"8d1308025d4bb6dc4ae6ecc49e7a6fc4aed8f816ee202c794ae33247ecf45ad3","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"146c7b23aef0d8b4111579ac52545235557be98314d475d9ec132169f0e1fd65","unstructured":"yes","targets":["state#/fields/network/field_type/object/dns_servers"]},
"group#29c50ac8d82feb20491bb81ea28a52e9abd7cc734d125c165419cbc75afc4bab":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_2430","chunk_sha256":"8d1308025d4bb6dc4ae6ecc49e7a6fc4aed8f816ee202c794ae33247ecf45ad3","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"29c50ac8d82feb20491bb81ea28a52e9abd7cc734d125c165419cbc75afc4bab","unstructured":"yes","targets":["state#/fields/network/field_type/object/dns_servers/field_type/array"]},
"group#87d303b417d58a2c089b54f120de51a097c942e5ac75e5a4e93bdb244b8c2077":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87d303b417d58a2c089b54f120de51a097c942e5ac75e5a4e93bdb244b8c2077","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces"]},
"group#784475be2c5748b05fe432905b85af053e33ef591d34fc9ef8e83569dbab74c4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"784475be2c5748b05fe432905b85af053e33ef591d34fc9ef8e83569dbab74c4","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array"]},
"group#8d6bc193eda3da84db2781c3aa892edc47ae457bd9df755f205b7191d1b5b11b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d6bc193eda3da84db2781c3aa892edc47ae457bd9df755f205b7191d1b5b11b","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/addresses"]},
"group#b6a02be83646a34fa91bbc1c6cc8657cb426c8637018cdb6e0f3e37ffb9e7dba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6a02be83646a34fa91bbc1c6cc8657cb426c8637018cdb6e0f3e37ffb9e7dba","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/addresses/field_type/array"]},
"group#5103a8dd0634a3d37b3a70010675b6c6664d02e742c7f9fa99c819ed5230848b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5103a8dd0634a3d37b3a70010675b6c6664d02e742c7f9fa99c819ed5230848b","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/mac"]},
"group#26a3898267321be45c035d1fa304709b8f44a550f45cd3e6cd5bf66734083aa9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"26a3898267321be45c035d1fa304709b8f44a550f45cd3e6cd5bf66734083aa9","unstructured":"no","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/mtu"]},
"group#bcbbdef57a231c6bc781b1c3eb1a9977359c9fcc66fdfb70baebff33a2f95065":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcbbdef57a231c6bc781b1c3eb1a9977359c9fcc66fdfb70baebff33a2f95065","unstructured":"yes","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/name"]},
"group#b18ef799fe4f0133412586ef8232f517cb8fe5ea1f805a3ecac942bdb019d6ea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b18ef799fe4f0133412586ef8232f517cb8fe5ea1f805a3ecac942bdb019d6ea","unstructured":"unresolved","targets":["state#/fields/network/field_type/object/interfaces/field_type/array/object/state"]},
"group#8d0e25bae809a64da47a86241f5936fe51468ff13c0125353f6bb2fa67e08c51":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d0e25bae809a64da47a86241f5936fe51468ff13c0125353f6bb2fa67e08c51","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes"]},
"group#e049a88eebd047e3e15847f49b7b5b555aa986cf37550a0e1f7ef4c531ab5754":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e049a88eebd047e3e15847f49b7b5b555aa986cf37550a0e1f7ef4c531ab5754","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array"]},
"group#8887115a6f910dde7efe3bcef17e50a467fef9e82df94af9cd6a5ac21e43bdc0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8887115a6f910dde7efe3bcef17e50a467fef9e82df94af9cd6a5ac21e43bdc0","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/destination"]},
"group#251425a1b74f96dac24df0fdd1b373b64d77ecd0a24cf8a683f9b3ec7f3b3aa5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"251425a1b74f96dac24df0fdd1b373b64d77ecd0a24cf8a683f9b3ec7f3b3aa5","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/gateway"]},
"group#e00ef39575eb8736e10432695830ce6b76fa8fbe1dc8291d925e765031302801":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e00ef39575eb8736e10432695830ce6b76fa8fbe1dc8291d925e765031302801","unstructured":"yes","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/interface"]},
"group#4249da22daa9141dbcdb3bd786c8c0b0df936ed072c87a2419c4216bdb94db70":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4249da22daa9141dbcdb3bd786c8c0b0df936ed072c87a2419c4216bdb94db70","unstructured":"no","targets":["state#/fields/network/field_type/object/routes/field_type/array/object/metric"]},
"group#1d60003028df74e03ba310c586253c70f33b4ae654c34b2fb416344c290d8b18":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d60003028df74e03ba310c586253c70f33b4ae654c34b2fb416344c290d8b18","unstructured":"yes","targets":["state#/fields/packages/field_type/array"]},
"group#476589c7a1b1b1f6df4c4dc7ed65a2be70112fc624d00c32e573c77675073e86":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"476589c7a1b1b1f6df4c4dc7ed65a2be70112fc624d00c32e573c77675073e86","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/arch"]},
"group#a9f9ebb4c19108390e3d8fe5aa5f214befd9d47f48d04c18015d0cbe29f8ee56":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a9f9ebb4c19108390e3d8fe5aa5f214befd9d47f48d04c18015d0cbe29f8ee56","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/name"]},
"group#2d2a7fe2b1f3d5b74a32ff08bfdae9416d7f5b3fbbbdb72598a627ca1332209a":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_86","chunk_sha256":"6b922567d32465d40eef072430d4ce147fbc0e9a5771c81508ad1294b596af14","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2d2a7fe2b1f3d5b74a32ff08bfdae9416d7f5b3fbbbdb72598a627ca1332209a","unstructured":"yes","targets":["state#/fields/packages/field_type/array/object/version"]},
"group#883a227798c8ac33fdb46e31fff36d13ea13364fb94f059e8c28068cb5a1872c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"883a227798c8ac33fdb46e31fff36d13ea13364fb94f059e8c28068cb5a1872c","unstructured":"yes","targets":["state#/fields/plugins/field_type/map"]},
"group#80bdd04bdd3bde9a9c3340ed07f4d103c36ba6ad00763f7a6caa0719b06a76a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80bdd04bdd3bde9a9c3340ed07f4d103c36ba6ad00763f7a6caa0719b06a76a8","unstructured":"yes","targets":["state#/fields/plugins/field_type/map/@key"]},
"group#b41b0643dda863b1b5c280b84c7729b98d7a77e4629251845e831f65679ad54d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b41b0643dda863b1b5c280b84c7729b98d7a77e4629251845e831f65679ad54d","unstructured":"yes","targets":["state#/fields/services/field_type/array"]},
"group#85fbffd03554e95cdffa6cc1c6244bf5c9321fea1f30daaba3f35b3487becc8f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85fbffd03554e95cdffa6cc1c6244bf5c9321fea1f30daaba3f35b3487becc8f","unstructured":"no","targets":["state#/fields/services/field_type/array/object/enabled"]},
"group#8ce20d022c32f0530a47928d24502b528997b6c258c1f75a5b03285047ab4063":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8ce20d022c32f0530a47928d24502b528997b6c258c1f75a5b03285047ab4063","unstructured":"yes","targets":["state#/fields/services/field_type/array/object/name"]},
"group#e4f29b4b0cf9fc1f6d3e9019957cf5b2258230a5ec59d3b9821e3d3bbea804dc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e4f29b4b0cf9fc1f6d3e9019957cf5b2258230a5ec59d3b9821e3d3bbea804dc","unstructured":"no","targets":["state#/fields/services/field_type/array/object/running"]},
"group#ac35d1cdac709bc0ffab671f01a83dd15127954ec7179d094806a092236a9691":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac35d1cdac709bc0ffab671f01a83dd15127954ec7179d094806a092236a9691","unstructured":"yes","targets":["state#/fields/services/field_type/array/object/unit_type"]},
"group#70f21c01c75fb19885dabe5e615003b4b2216dc9d0d1c2cbe8ab78f9aeb60764":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70f21c01c75fb19885dabe5e615003b4b2216dc9d0d1c2cbe8ab78f9aeb60764","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices"]},
"group#54b8949d6dea8e994c92079e1db288e3bacd88c6e081e1e30cac62e15d797d25":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54b8949d6dea8e994c92079e1db288e3bacd88c6e081e1e30cac62e15d797d25","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array"]},
"group#4e9e82c332b352625fcaa2a426e69bda050c62d551e3624f6e02b395cf317ddc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e9e82c332b352625fcaa2a426e69bda050c62d551e3624f6e02b395cf317ddc","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/fstype"]},
"group#1bf20cc026123f397395e6d2af3577a8fbc01d68e3e7c712efd40b9ffc9147fb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1bf20cc026123f397395e6d2af3577a8fbc01d68e3e7c712efd40b9ffc9147fb","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/mountpoint"]},
"group#ef6bca6ee135145d8be69af2441c2b95107b155ababd357cdf3ed4c8a7a6a0ae":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef6bca6ee135145d8be69af2441c2b95107b155ababd357cdf3ed4c8a7a6a0ae","unstructured":"yes","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/name"]},
"group#4cfd75352c02b68984e963a12fd65c41d683cfcc3ba018e4e9ab9353d7e4bf69":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4cfd75352c02b68984e963a12fd65c41d683cfcc3ba018e4e9ab9353d7e4bf69","unstructured":"unresolved","targets":["state#/fields/storage/field_type/object/block_devices/field_type/array/object/size_bytes"]},
"group#46d5bb12a3ddeaa84c8e4308fbb02cff99db7fafe032c11d3b9c1ab472bf6efa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46d5bb12a3ddeaa84c8e4308fbb02cff99db7fafe032c11d3b9c1ab472bf6efa","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts"]},
"group#959dd3e216c6a12a0d5f4a3792dbfeeab26fedbfae71cbb3599843000640ae41":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"959dd3e216c6a12a0d5f4a3792dbfeeab26fedbfae71cbb3599843000640ae41","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array"]},
"group#3eb45e93adb00577aacdadb85877909bf3054eabf69084d537fd16d4a4edfd93":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3eb45e93adb00577aacdadb85877909bf3054eabf69084d537fd16d4a4edfd93","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/fstype"]},
"group#2ccde94cdb79ee1b8c6da412205c909319f2c90e19088350ede07d31a5e7461b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2ccde94cdb79ee1b8c6da412205c909319f2c90e19088350ede07d31a5e7461b","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/options"]},
"group#1371a7ab9463623a3702d79cd30d6c71de0f1630cd29e75c7f90bbd338d56627":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1371a7ab9463623a3702d79cd30d6c71de0f1630cd29e75c7f90bbd338d56627","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/source"]},
"group#243bf8343cbc76e4aba6f491295bbf841f35114ecfef5bdd507b703efa51dac5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"243bf8343cbc76e4aba6f491295bbf841f35114ecfef5bdd507b703efa51dac5","unstructured":"yes","targets":["state#/fields/storage/field_type/object/mounts/field_type/array/object/target"]},
"group#d50626ebcefc8038e3ee3fc25f3cffee528c25e50f91bc6598b9d72d7510d496":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d50626ebcefc8038e3ee3fc25f3cffee528c25e50f91bc6598b9d72d7510d496","unstructured":"yes","targets":["state#/fields/system/field_type/object/kernel_version"]},
"group#7fdb52de7ea04cdc17c8f8914be99ec8f9812e68a08af47a72cb99a87ebc9f1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7fdb52de7ea04cdc17c8f8914be99ec8f9812e68a08af47a72cb99a87ebc9f1e","unstructured":"yes","targets":["state#/fields/system/field_type/object/locale"]},
"group#3f650c372f337445ebfdae19c0a13975649622a631e2bddcfd4f22b3dcd9b117":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3f650c372f337445ebfdae19c0a13975649622a631e2bddcfd4f22b3dcd9b117","unstructured":"yes","targets":["state#/fields/system/field_type/object/os_release"]},
"group#21c07fae8081111df1d875675a17b7674a302b6bb335f28f78875dd9f048be93":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_85ba6d0013717db2de1977aa_structured-v3_3","chunk_sha256":"c85172ebd4762389882ef7097b8c9d0e6d5bc5cd2a8320ba27c2b51b42570c74","source_sha256":"07e340ad656a0affc89121411be3466bf8949e50fdd03b8f2cca05ef4d89c74e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-8.md","version_id":"ver_85ba6d0013717db2de1977aa"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"21c07fae8081111df1d875675a17b7674a302b6bb335f28f78875dd9f048be93","unstructured":"yes","targets":["state#/fields/system/field_type/object/timezone"]},
"group#18d3a3c7eb95fef5e56363e1cc0590d5970df9cbcca50cb443e9b8f4a1bd12e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18d3a3c7eb95fef5e56363e1cc0590d5970df9cbcca50cb443e9b8f4a1bd12e8","unstructured":"unresolved","targets":["state#/fields/system/field_type/object/uptime_seconds"]},
"group#815c18bbbfe6fc53a38461bfda44fc5d91a9234d01f2656b62400f6655bf663d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"815c18bbbfe6fc53a38461bfda44fc5d91a9234d01f2656b62400f6655bf663d","unstructured":"yes","targets":["state#/fields/users/field_type/array"]},
"group#1644f16a4ff739f00a8ef755c85a446b88fb96320e4cebf91c3b34b61f4a7753":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1644f16a4ff739f00a8ef755c85a446b88fb96320e4cebf91c3b34b61f4a7753","unstructured":"unresolved","targets":["state#/fields/users/field_type/array/object/gid"]},
"group#733b07e979ef42426425effba93ef71be78ebefa89337280d710238b8b9e8957":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_23","chunk_sha256":"ddec5a98e472e30e6b93c974b6279a40759e904a466f44e520401ca1ad4e65b7","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"733b07e979ef42426425effba93ef71be78ebefa89337280d710238b8b9e8957","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/groups"]},
"group#8c285cde0efb2f55b52dfd97631b78b3bab797ab83e196cd5a4033ff8f86a654":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_221","chunk_sha256":"d45d21a8f1adf908c6145752d1380774c5c6394762b33cd4dd3e2fd61f3c7a99","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8c285cde0efb2f55b52dfd97631b78b3bab797ab83e196cd5a4033ff8f86a654","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/groups/field_type/array"]},
"group#e1ff38d9101c3e030532405d891242b0b21707d075f7be2c2144d80e8a0cd8b9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e1ff38d9101c3e030532405d891242b0b21707d075f7be2c2144d80e8a0cd8b9","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/home"]},
"group#9c48f2c99b3d81e7fc3526abe811b426bbdc55771da129f7ae17e85e5f96ee53":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"9c48f2c99b3d81e7fc3526abe811b426bbdc55771da129f7ae17e85e5f96ee53","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/name"]},
"group#f479aa7d1654317670a381e75c556999b0e9b3eba018bb8034734992e06994ee":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f479aa7d1654317670a381e75c556999b0e9b3eba018bb8034734992e06994ee","unstructured":"yes","targets":["state#/fields/users/field_type/array/object/shell"]},
"group#0c094b64dad29aa5184b79929ec8ab2907a43aed3d46071394e36f15ffca58bc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c094b64dad29aa5184b79929ec8ab2907a43aed3d46071394e36f15ffca58bc","unstructured":"unresolved","targets":["state#/fields/users/field_type/array/object/uid"]},
"group#5d1539e2bcd5f9db6b2abd803e5f269fe85ea5609abbf6d9de10ccaf17afde92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d1539e2bcd5f9db6b2abd803e5f269fe85ea5609abbf6d9de10ccaf17afde92","unstructured":"yes","targets":["method_input:capture_state#/methods/capture_state/args"]},
"group#82437f15429228170585c3c8d377c41f15b207324b234bae669574e5c49471bb":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_6f6ee26a5c7301d49527398a_structured-v3_1","chunk_sha256":"d028d4d2669587db7b61aff26fa922d29951abd23c548ac381da8b9c5fcc7e32","source_sha256":"2537db692a7d5417a2cdb80a3764947465e14a06b106f9f837e651090f9ed7fa","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cp/cp-9.md","version_id":"ver_6f6ee26a5c7301d49527398a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"82437f15429228170585c3c8d377c41f15b207324b234bae669574e5c49471bb","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns"]},
"group#e0a7281e75d922f21628a3183eb45af6a5c9f56850f9b08bbc0f92adb0217cb1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0a7281e75d922f21628a3183eb45af6a5c9f56850f9b08bbc0f92adb0217cb1","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BlockDeviceInfo"]},
"group#ff306063088b4c1f3b9b7415dd261403e4bf869a143d72cf471066d8db3c30f9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff306063088b4c1f3b9b7415dd261403e4bf869a143d72cf471066d8db3c30f9","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo"]},
"group#b7da37da7b165eece3d3b8bcf9dd280551d1968c4b939c52bbd93dcebedf7c22":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_3439","chunk_sha256":"3e3034859a006f3fb591921e106de5f613307f94214612b83ae0d149d13e20ec","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b7da37da7b165eece3d3b8bcf9dd280551d1968c4b939c52bbd93dcebedf7c22","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/BridgeInfo/properties/ports/items"]},
"group#7021ead108ba920b7586ac8a27f2907bb4571af42430066624617fc110424546":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7021ead108ba920b7586ac8a27f2907bb4571af42430066624617fc110424546","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerInfo"]},
"group#9bafd88304314b31df2a191a968d984aefbfb9784bd25d26c911821b56ea1203":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bafd88304314b31df2a191a968d984aefbfb9784bd25d26c911821b56ea1203","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState"]},
"group#9967ed3f654e6992c51421d1042dc67a0c069c85454487cf7d5ac4ced4d0e0b8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9967ed3f654e6992c51421d1042dc67a0c069c85454487cf7d5ac4ced4d0e0b8","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ContainerState/properties/instances/items"]},
"group#d7289c339ac77ecbee87af9dd4336db44c36947212eaafd46734106da148c939":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7289c339ac77ecbee87af9dd4336db44c36947212eaafd46734106da148c939","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo"]},
"group#6daa01cedeb9b03e00743cc59fa9238c28e574a06f4303f5b305c6e2ee39a8b9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6daa01cedeb9b03e00743cc59fa9238c28e574a06f4303f5b305c6e2ee39a8b9","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/InterfaceInfo/properties/addresses/items"]},
"group#1891560bbd6e5f33e182b863c2881e2ad2afaa4222dd2f2c98fa548817248433":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1891560bbd6e5f33e182b863c2881e2ad2afaa4222dd2f2c98fa548817248433","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/MountInfo"]},
"group#e68a83083cb37a73bc5151a6f769953e65bbf153c4adbf580f125bb1d5372a04":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e68a83083cb37a73bc5151a6f769953e65bbf153c4adbf580f125bb1d5372a04","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState"]},
"group#729fc3dbc00401aeccd052aa618b99e0786571c7edb7ba14da2ca590517db626":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"729fc3dbc00401aeccd052aa618b99e0786571c7edb7ba14da2ca590517db626","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/bridges/items"]},
"group#fce5a5ad6df90b457bb553287790bed04738ccfdfd68c603ffe8c239423e8728":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fce5a5ad6df90b457bb553287790bed04738ccfdfd68c603ffe8c239423e8728","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/dns_servers/items"]},
"group#5f15eef7860a27e2ea009aefc1455f45d9951f62bd789f65dfb4b8f07cd26ef3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f15eef7860a27e2ea009aefc1455f45d9951f62bd789f65dfb4b8f07cd26ef3","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/interfaces/items"]},
"group#25e0263a84c6e64707e61154e96098694cff36b9fb9c5e1853bb973691c34424":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25e0263a84c6e64707e61154e96098694cff36b9fb9c5e1853bb973691c34424","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/NetworkState/properties/routes/items"]},
"group#63ab3e20ac311b958a85e2157e223c3eccc7205f58d4de6edd33be29e63ad727":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63ab3e20ac311b958a85e2157e223c3eccc7205f58d4de6edd33be29e63ad727","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/PackageInfo"]},
"group#abb2f63ab9f617349a23c35beae5e76a60c2379bc50c8df0b9efbba2b89ffa4a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abb2f63ab9f617349a23c35beae5e76a60c2379bc50c8df0b9efbba2b89ffa4a","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/RouteInfo"]},
"group#85f1d07fa9df2d36c740725bbd3d9101f386e8477b01880c44a582467768f322":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85f1d07fa9df2d36c740725bbd3d9101f386e8477b01880c44a582467768f322","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/ServiceState"]},
"group#cc25b71b79ebb6d55b933e2b9c15f3af043ff344886440013618dc80d9574b96":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc25b71b79ebb6d55b933e2b9c15f3af043ff344886440013618dc80d9574b96","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState"]},
"group#85b013e1912ac4ba99fcd284611d13975b2e2c0902807c94a37a8f341c3e5035":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85b013e1912ac4ba99fcd284611d13975b2e2c0902807c94a37a8f341c3e5035","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/block_devices/items"]},
"group#8f3137e21ca3275d6c1cd357dca0b18dbb5ca7009e7ce57a43da50a90c7aea4e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f3137e21ca3275d6c1cd357dca0b18dbb5ca7009e7ce57a43da50a90c7aea4e","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/StorageState/properties/mounts/items"]},
"group#c3d5c30754dc3c109900d6f20df72550eef063cb214cadb410911df363995234":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c3d5c30754dc3c109900d6f20df72550eef063cb214cadb410911df363995234","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/SystemInfo"]},
"group#b5b01d36270ac64f1ba5b2ffb6cee03342d1338c6640da9b0ec2f81f62d069ac":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"b5b01d36270ac64f1ba5b2ffb6cee03342d1338c6640da9b0ec2f81f62d069ac","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo"]},
"group#349ba5e765b9aa716282ddf4f0531eb9d5d1873264085c7bebc29ee91b94748c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"349ba5e765b9aa716282ddf4f0531eb9d5d1873264085c7bebc29ee91b94748c","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/$defs/UserInfo/properties/groups/items"]},
"group#199bc23d88199c7c60acca9fae69e11da89d8a3976275640d623fcf767be7daa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"199bc23d88199c7c60acca9fae69e11da89d8a3976275640d623fcf767be7daa","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/packages/items"]},
"group#de6cf7570bf0cc4636c21adb7f911d081dbe035e2ef61b8544d010fc10244f93":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"de6cf7570bf0cc4636c21adb7f911d081dbe035e2ef61b8544d010fc10244f93","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/plugins/additionalProperties"]},
"group#f50f753e8b6908888adf12e2c24698ee4eafa1fba33dc89888db1dab2c2b5293":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f50f753e8b6908888adf12e2c24698ee4eafa1fba33dc89888db1dab2c2b5293","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/services/items"]},
"group#1dc8e605a03e23dafdeeac2ba654bcbe7d079a1d2aaf730f9fb605e3f1551833":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1dc8e605a03e23dafdeeac2ba654bcbe7d079a1d2aaf730f9fb605e3f1551833","unstructured":"yes","targets":["method_result:capture_state#/methods/capture_state/returns/properties/users/items"]},
"group#913f5f7a17e948e9d0706a7ba85d73f8cefc38b849572a233de1326a1b4208a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"913f5f7a17e948e9d0706a7ba85d73f8cefc38b849572a233de1326a1b4208a5","unstructured":"yes","targets":["method_input:set_hostname#/methods/set_hostname/args"]},
"group#24980d8d0151f94cf91a68cc6fb5c77a15c294c47b5b1e627f4e974b86471642":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24980d8d0151f94cf91a68cc6fb5c77a15c294c47b5b1e627f4e974b86471642","unstructured":"yes","targets":["method_input:set_hostname#/methods/set_hostname/args/properties/hostname"]},
"group#5d741979b1167bde13acd331dcbe8abbaa444d3aca3ed0da710c9aca97ea02b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d741979b1167bde13acd331dcbe8abbaa444d3aca3ed0da710c9aca97ea02b3","unstructured":"no","targets":["method_result:set_hostname#/methods/set_hostname/returns"]},
"group#19f908ed512f7cc7faf6ebaeefcdb9e8945822894228057deea931fbccc00448":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"19f908ed512f7cc7faf6ebaeefcdb9e8945822894228057deea931fbccc00448","unstructured":"no","targets":["method_result:set_hostname#/methods/set_hostname/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
