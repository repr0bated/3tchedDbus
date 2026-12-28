use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

macro_rules! path_input {
    ($name:ident) => {
        #[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            pub path: String,
        }
    };
}

path_input!(CreateSubvolumeInput);
path_input!(DeleteSubvolumeInput);
path_input!(ListSubvolumesInput);
path_input!(ScrubStartInput);
path_input!(ScrubStatusInput);
path_input!(BalanceStartInput);
path_input!(BalanceStatusInput);
path_input!(FilesystemDfInput);
path_input!(FilesystemUsageInput);

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnapshotInput {
    pub source: String,
    pub destination: String,
    #[serde(default)]
    pub readonly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceAddInput {
    pub device: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceRemoveInput {
    pub device: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SubvolumeRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"38bc6a07ee9b17645cc033b14f6c1be92b0eec72d1044ffb5bb95941112aeea1","st":[57,900,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc1cb2c37557c288b65c77e9ee977375162855f2902c5c92ca399650b3100dee","st":[66,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"442ca42e5a3ad497d6dd409338581c433e9fa0ccbcff38580bc87027636ffcdb","st":[57,850,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub parent_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97d12be9ad79842b8d879bc97fce4f1e141891df68d138774ac4aeb1a79c9ecc","st":[30,550,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub generation: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_221","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"770fee4cf216a4f9b8612f46aaa5f58fc0732157e34d1190434430e65394a6fd","st":[74,960,1],"unstructured":"yes","semantic_type_hint":"uuid"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_6","chunk_sha256":"e267eca32b11ed9a03ee2e15e129946235e5c5ac6e5c54ecfd9525eb742d42ab","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1d8ce004c9617e59260acf451daf426f7625b87f44681cf9916bccaf4c1eca76","st":[74,860,3],"unstructured":"yes","semantic_type_hint":"uuid"} */ pub parent_uuid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"eb614dd85832d044b448187ca423ce523b7631c4ee787716422133d1f894c7bc","st":[74,890,3],"unstructured":"yes","semantic_type_hint":"uuid"} */ pub received_uuid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e22988cec85f974f605032c85c459e1ae99a16cfca6614acf8acbfc946e9ae1b","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub readonly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SubvolumeMutationOutput {
    pub operation: String,
    pub path: String,
    pub subvolume: SubvolumeRecord,
    pub total_subvolumes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteSubvolumeOutput {
    pub path: String,
    pub removed_subvolume_id: u64,
    pub remaining_subvolumes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListSubvolumesOutput {
    pub filesystem_uuid: String,
    pub subvolumes: Vec<SubvolumeRecord>,
    pub total: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e2c1f375a91c796c60859bd04eb3f6c22a1b401f73a77b1ba7ed278df16e977","st":[8,980,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Null means no application-level count cap; filesystem/resource constraints still apply.
    pub maximum_supported: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScrubProgressRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff6002464898dd559bb55a513348b95ff2d81567ba724316c54398284186e4c3","st":[57,730,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub device_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"70950e6b23504bbf699dfb6b6e30a5d52d4f1296a85bf18ddae48663f85c913e","st":[62,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub data_bytes_scrubbed: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5270fd85e20aa602f4f7a73640b3bf41315e0247ea74b579a6e9d5ff110d9d03","st":[62,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub tree_bytes_scrubbed: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e1205e7e82058de3601d8dc5cf58f9a9e6c305e86e79914003c8b9bc702a2c51","st":[8,590,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub read_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7eb82de3e15a4dbd86d8e29f8cb05ddd381f79d02f84c53b5efffdfc0d2ffdae","st":[8,710,3],"unstructured":"no","semantic_type_hint":"count"} */ pub checksum_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"dd3747d552607f0ffe9e69c169f0fd37e06f3ddb7ca2d07b54496b2f59d56cf9","st":[8,570,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub verify_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f86f83bd0ca0ced8a472afa29265189ad0d3d68220fa94ccdd873d216f130efc","st":[8,750,3],"unstructured":"no","semantic_type_hint":"count"} */ pub uncorrectable_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3340941c7841b3437c8b1cff0e2b82160217321eb29eba437f6c493f37a0816f","st":[8,660,3],"unstructured":"no","semantic_type_hint":"count"} */ pub corrected_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScrubState {
    Idle,
    Running,
    Completed,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScrubOutput {
    pub filesystem_uuid: String,
    pub state: ScrubState,
    pub devices: Vec<ScrubProgressRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BalanceState {
    Idle,
    Running,
    Paused,
    PauseRequested,
    CancelRequested,
    Completed,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BalanceProgressRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e481982062bd676bb5d380aa6d784f69546b26d0a65db914e39cb4ca9732c546","st":[8,760,3],"unstructured":"no","semantic_type_hint":"count"} */ pub expected_chunks: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bfa4f29efbf637c506a8fe0d630d941e11ad51e5eb0fafd76fb09ed964696cbf","st":[8,740,3],"unstructured":"no","semantic_type_hint":"count"} */ pub considered_chunks: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ffe16c55d00a274a9c33e29bd110b2cb9ec79475b781d654a706c99338a7819e","st":[8,810,3],"unstructured":"no","semantic_type_hint":"count"} */ pub completed_chunks: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BalanceOutput {
    pub filesystem_uuid: String,
    pub state: BalanceState,
    pub progress: Option<BalanceProgressRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpaceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfd651adf2efd87644fa4b8239613efa2afb1dffe4946d6cd68d1dfdb1f4cdcd","st":[30,910,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub flags: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a32c117cf75c6b145d736fcba36d7e07d03bcf427fe05a925a581ea692b383aa","st":[62,780,3],"unstructured":"no","semantic_type_hint":"size"} */ pub total_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7ba5e4f41e64d40ea94f6764241f2f3fca1f62edf31a0920e23aa40caa0573f5","st":[62,780,3],"unstructured":"no","semantic_type_hint":"size"} */ pub used_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FilesystemDfOutput {
    pub filesystem_uuid: String,
    pub spaces: Vec<SpaceRecord>,
    pub allocated_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2d5c29790a5efa2c9c1b586daa507b246b51e0e77dc8d17dc686d84553e3e9fb","st":[57,960,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub id: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_138","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"f1597b4291aa6d4b4ae628ae4c4d116c1fb0541f25097ea1d4a1f792b75cf54e","st":[74,960,1],"unstructured":"unresolved","semantic_type_hint":"uuid"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d93326c3247143b489d434aee3cac33224c9f429f6a017759c6abd6f1d81c543","st":[22,850,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8bdec2d2d0f8d28c0cd16a9ab2bc0ea8f5b148c711ad5f3bd7a54edcf38d5d4b","st":[62,820,3],"unstructured":"no","semantic_type_hint":"size"} */ pub total_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8a4ea39e69b029e4c5a2d860ef5f52b5132636d3686b4ed1cd9644f66dabc4bf","st":[62,720,3],"unstructured":"no","semantic_type_hint":"size"} */ pub bytes_used: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FilesystemUsageOutput {
    pub filesystem_uuid: String,
    pub generation: u64,
    pub node_size: u32,
    pub sector_size: u32,
    pub devices: Vec<DeviceRecord>,
    pub spaces: Vec<SpaceRecord>,
    pub device_total_bytes: u64,
    pub allocated_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceMutationOutput {
    pub operation: String,
    pub filesystem_uuid: String,
    pub device: String,
    pub devices: Vec<DeviceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.btrfs.schema@v3"))]
#[schemars(extend("x-oscal-category" = "storage"))]
pub struct BtrfsState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"799e7dfb36aaf38691eb7c8e84a9b9506b17e1ff9a4654e2544c2b5fe13d882d","st":[8,950,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Null means no application-level count cap; filesystem/resource constraints still apply.
    pub maximum_subvolumes: Option<u64>,
    pub deployment_transport: String,
}

impl Default for BtrfsState {
    fn default() -> Self {
        Self {
            maximum_subvolumes: None,
            deployment_transport: "btrfs_send_receive".into(),
        }
    }
}

#[derive(Debug, Clone)]
struct FsIdentity {
    uuid: String,
    generation: u64,
    node_size: u32,
    sector_size: u32,
}

trait BtrfsBackend: Send + Sync {
    fn filesystem(&self, path: &Path) -> Result<FsIdentity>;
    fn list_subvolumes(&self, path: &Path) -> Result<Vec<SubvolumeRecord>>;
    fn subvolume_info(&self, path: &Path) -> Result<SubvolumeRecord>;
    fn subvolume_lookup(&self, path: &Path) -> Result<Option<SubvolumeRecord>>;
    fn create_subvolume(&self, path: &Path) -> Result<()>;
    fn delete_subvolume(&self, path: &Path) -> Result<()>;
    fn snapshot(&self, source: &Path, destination: &Path, readonly: bool) -> Result<()>;
    fn scrub_start(&self, path: &Path) -> Result<Vec<ScrubProgressRecord>>;
    fn scrub_status(&self, path: &Path) -> Result<Vec<ScrubProgressRecord>>;
    fn balance_start(&self, path: &Path) -> Result<BalanceProgressRecord>;
    fn balance_status(&self, path: &Path) -> Result<Option<(BalanceState, BalanceProgressRecord)>>;
    fn spaces(&self, path: &Path) -> Result<Vec<SpaceRecord>>;
    fn devices(&self, path: &Path) -> Result<Vec<DeviceRecord>>;
    fn is_block_device(&self, path: &Path) -> Result<bool>;
    fn matching_device_id(&self, device: &Path, devices: &[DeviceRecord]) -> Result<Option<u64>>;
    fn device_add(&self, path: &Path, device: &Path) -> Result<()>;
    fn device_remove(&self, path: &Path, device_id: u64) -> Result<()>;
}

struct NativeBtrfsBackend;

fn open(path: &Path) -> Result<File> {
    File::open(path).with_context(|| format!("open {}", path.display()))
}
fn c_leaf(path: &Path) -> Result<(File, CString)> {
    let parent = path.parent().context("path has no parent")?;
    let leaf = path.file_name().context("path has no leaf name")?;
    let leaf = CString::new(leaf.as_encoded_bytes()).context("path contains NUL")?;
    Ok((open(parent)?, leaf))
}
fn optional_uuid(uuid: uuid::Uuid) -> Option<String> {
    (!uuid.is_nil()).then(|| uuid.to_string())
}

fn subvolume_record(info: btrfs_uapi::subvolume::SubvolumeInfo) -> SubvolumeRecord {
    SubvolumeRecord {
        id: info.id,
        name: info.name,
        parent_id: info.parent_id,
        generation: info.generation,
        uuid: info.uuid.to_string(),
        parent_uuid: optional_uuid(info.parent_uuid),
        received_uuid: optional_uuid(info.received_uuid),
        readonly: info
            .flags
            .contains(btrfs_uapi::subvolume::SubvolumeFlags::RDONLY),
    }
}

impl NativeBtrfsBackend {
    fn fs_file(path: &Path) -> Result<(File, btrfs_uapi::filesystem::FilesystemInfo)> {
        let file = open(path)?;
        let info = btrfs_uapi::filesystem::filesystem_info(file.as_fd())
            .context("query btrfs filesystem")?;
        Ok((file, info))
    }
}

impl BtrfsBackend for NativeBtrfsBackend {
    fn filesystem(&self, path: &Path) -> Result<FsIdentity> {
        let (_, i) = Self::fs_file(path)?;
        Ok(FsIdentity {
            uuid: i.uuid.to_string(),
            generation: i.generation,
            node_size: i.nodesize,
            sector_size: i.sectorsize,
        })
    }
    fn list_subvolumes(&self, path: &Path) -> Result<Vec<SubvolumeRecord>> {
        let file = open(path)?;
        btrfs_uapi::subvolume::subvolume_list(file.as_fd())
            .context("list btrfs subvolumes")?
            .into_iter()
            .map(|i| {
                Ok(SubvolumeRecord {
                    id: i.root_id,
                    name: i.name,
                    parent_id: i.parent_id,
                    generation: i.generation,
                    uuid: i.uuid.to_string(),
                    parent_uuid: optional_uuid(i.parent_uuid),
                    received_uuid: optional_uuid(i.received_uuid),
                    readonly: i
                        .flags
                        .contains(btrfs_uapi::subvolume::SubvolumeFlags::RDONLY),
                })
            })
            .collect()
    }
    fn subvolume_info(&self, path: &Path) -> Result<SubvolumeRecord> {
        Ok(subvolume_record(
            btrfs_uapi::subvolume::subvolume_info(open(path)?.as_fd())
                .context("query btrfs subvolume")?,
        ))
    }
    fn subvolume_lookup(&self, path: &Path) -> Result<Option<SubvolumeRecord>> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("open {}", path.display()));
            }
        };
        match btrfs_uapi::subvolume::subvolume_info(file.as_fd()) {
            Ok(info) => Ok(Some(subvolume_record(info))),
            Err(error) if error as i32 == nix::libc::ENOENT => Ok(None),
            Err(error) => Err(anyhow::Error::new(error).context("query btrfs subvolume")),
        }
    }
    fn create_subvolume(&self, path: &Path) -> Result<()> {
        let (parent, leaf) = c_leaf(path)?;
        btrfs_uapi::subvolume::subvolume_create(parent.as_fd(), &leaf, &[])
            .context("create btrfs subvolume")
    }
    fn delete_subvolume(&self, path: &Path) -> Result<()> {
        let info = self.subvolume_info(path)?;
        let (parent, leaf) = c_leaf(path)?;
        btrfs_uapi::subvolume::subvolume_delete(parent.as_fd(), &leaf)
            .context("delete btrfs subvolume")?;
        btrfs_uapi::filesystem::sync(parent.as_fd()).context(
            "subvolume delete ioctl succeeded but filesystem sync failed; deletion effect is indeterminate",
        )?;
        btrfs_uapi::subvolume::subvol_sync_wait_one(parent.as_fd(), info.id)
            .context("subvolume delete and sync succeeded but cleanup wait failed; target may already be absent")
    }
    fn snapshot(&self, source: &Path, destination: &Path, readonly: bool) -> Result<()> {
        let source = open(source)?;
        let (parent, leaf) = c_leaf(destination)?;
        btrfs_uapi::subvolume::snapshot_create(parent.as_fd(), source.as_fd(), &leaf, readonly, &[])
            .context("create btrfs snapshot")
    }
    fn scrub_start(&self, path: &Path) -> Result<Vec<ScrubProgressRecord>> {
        let (file, fs) = Self::fs_file(path)?;
        let devices =
            btrfs_uapi::device::device_info_all(file.as_fd(), &fs).context("list scrub devices")?;
        let mut completed = Vec::with_capacity(devices.len());
        for d in devices {
            let progress =
                btrfs_uapi::scrub::scrub_start(file.as_fd(), d.devid, false).map_err(|error| {
                    let scope = if completed.is_empty() {
                        "scrub start failed; kernel effect is indeterminate"
                    } else {
                        "scrub partially completed on earlier devices"
                    };
                    anyhow::Error::new(error).context(scope)
                })?;
            completed.push(scrub_record(d.devid, progress));
        }
        Ok(completed)
    }
    fn scrub_status(&self, path: &Path) -> Result<Vec<ScrubProgressRecord>> {
        let (file, fs) = Self::fs_file(path)?;
        let devices =
            btrfs_uapi::device::device_info_all(file.as_fd(), &fs).context("list scrub devices")?;
        devices
            .into_iter()
            .filter_map(
                |d| match btrfs_uapi::scrub::scrub_progress(file.as_fd(), d.devid) {
                    Ok(Some(p)) => Some(Ok(scrub_record(d.devid, p))),
                    Ok(None) => None,
                    Err(e) => Some(Err(
                        anyhow::Error::new(e).context("query btrfs scrub progress")
                    )),
                },
            )
            .collect()
    }
    fn balance_start(&self, path: &Path) -> Result<BalanceProgressRecord> {
        use btrfs_uapi::balance::BalanceFlags;
        let file = open(path)?;
        let p = btrfs_uapi::balance::balance(
            file.as_fd(),
            BalanceFlags::DATA | BalanceFlags::METADATA | BalanceFlags::SYSTEM,
            None,
            None,
            None,
        )
        .context("run btrfs balance")?;
        Ok(balance_record(p))
    }
    fn balance_status(&self, path: &Path) -> Result<Option<(BalanceState, BalanceProgressRecord)>> {
        use btrfs_uapi::balance::BalanceState as S;
        let file = open(path)?;
        match btrfs_uapi::balance::balance_progress(file.as_fd()) {
            Ok((s, p)) => {
                let state = if s.contains(S::CANCEL_REQ) {
                    BalanceState::CancelRequested
                } else if s.contains(S::PAUSE_REQ) {
                    BalanceState::PauseRequested
                } else if s.contains(S::RUNNING) {
                    BalanceState::Running
                } else {
                    BalanceState::Paused
                };
                Ok(Some((state, balance_record(p))))
            }
            Err(e) if e as i32 == nix::libc::ENOTCONN || e as i32 == nix::libc::ENOENT => Ok(None),
            Err(e) => Err(anyhow::Error::new(e).context("query btrfs balance progress")),
        }
    }
    fn spaces(&self, path: &Path) -> Result<Vec<SpaceRecord>> {
        let file = open(path)?;
        Ok(btrfs_uapi::space::space_info(file.as_fd())
            .context("query btrfs space info")?
            .into_iter()
            .map(|s| SpaceRecord {
                flags: s.flags.bits(),
                total_bytes: s.total_bytes,
                used_bytes: s.used_bytes,
            })
            .collect())
    }
    fn devices(&self, path: &Path) -> Result<Vec<DeviceRecord>> {
        let (file, fs) = Self::fs_file(path)?;
        Ok(btrfs_uapi::device::device_info_all(file.as_fd(), &fs)
            .context("query btrfs devices")?
            .into_iter()
            .map(|d| DeviceRecord {
                id: d.devid,
                uuid: d.uuid.to_string(),
                path: d.path,
                total_bytes: d.total_bytes,
                bytes_used: d.bytes_used,
            })
            .collect())
    }
    fn is_block_device(&self, path: &Path) -> Result<bool> {
        Ok(std::fs::metadata(path)?.file_type().is_block_device())
    }
    fn matching_device_id(&self, device: &Path, devices: &[DeviceRecord]) -> Result<Option<u64>> {
        let requested = std::fs::metadata(device)
            .with_context(|| format!("inspect block device {}", device.display()))?;
        if !requested.file_type().is_block_device() {
            return Ok(None);
        }
        let requested_rdev = requested.rdev();
        for member in devices {
            let metadata = std::fs::metadata(&member.path)
                .with_context(|| format!("inspect provider device {}", member.path))?;
            if metadata.file_type().is_block_device() && metadata.rdev() == requested_rdev {
                return Ok(Some(member.id));
            }
        }
        Ok(None)
    }
    fn device_add(&self, path: &Path, device: &Path) -> Result<()> {
        let file = open(path)?;
        let device = CString::new(device.as_os_str().as_encoded_bytes())?;
        btrfs_uapi::device::device_add(file.as_fd(), &device).context("add btrfs device")
    }
    fn device_remove(&self, path: &Path, device_id: u64) -> Result<()> {
        let file = open(path)?;
        btrfs_uapi::device::device_remove(
            file.as_fd(),
            &btrfs_uapi::device::DeviceSpec::Id(device_id),
        )
        .context("remove btrfs device")
    }
}

fn scrub_record(id: u64, p: btrfs_uapi::scrub::ScrubProgress) -> ScrubProgressRecord {
    ScrubProgressRecord {
        device_id: id,
        data_bytes_scrubbed: p.data_bytes_scrubbed,
        tree_bytes_scrubbed: p.tree_bytes_scrubbed,
        read_errors: p.read_errors,
        checksum_errors: p.csum_errors,
        verify_errors: p.verify_errors,
        uncorrectable_errors: p.uncorrectable_errors,
        corrected_errors: p.corrected_errors,
    }
}
fn balance_record(p: btrfs_uapi::balance::BalanceProgress) -> BalanceProgressRecord {
    BalanceProgressRecord {
        expected_chunks: p.expected,
        considered_chunks: p.considered,
        completed_chunks: p.completed,
    }
}

fn checked_path(raw: &str, allow_root: bool) -> Result<PathBuf> {
    if raw.is_empty() {
        bail!("path must not be empty");
    }
    if raw.as_bytes().contains(&0) {
        bail!("path contains NUL");
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        bail!("path must be absolute");
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        bail!("path must be lexically normalized");
    }
    if !allow_root && path == Path::new("/") {
        bail!("filesystem root is not a valid mutation target");
    }
    if !allow_root && path.file_name().is_none() {
        bail!("path must name a child entry");
    }
    Ok(path)
}

fn mutation_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn add_output(
    operation: &str,
    path: &Path,
    info: SubvolumeRecord,
    total: usize,
) -> Result<serde_json::Value> {
    Ok(serde_json::to_value(SubvolumeMutationOutput {
        operation: operation.into(),
        path: path.display().to_string(),
        subvolume: info,
        total_subvolumes: total as u64,
    })?)
}

fn dispatch_with_backend(
    backend: &dyn BtrfsBackend,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "create_subvolume" => {
            let i: CreateSubvolumeInput = serde_json::from_value(args.clone())?;
            let path = checked_path(&i.path, false)?;
            let parent = path.parent().unwrap();
            let _guard = mutation_lock()
                .lock()
                .map_err(|_| anyhow::anyhow!("btrfs mutation lock poisoned"))?;
            backend.filesystem(parent)?;
            backend.create_subvolume(&path)?;
            let info = backend.subvolume_info(&path)?;
            let after = backend.list_subvolumes(parent)?;
            if !after.iter().any(|s| s.id == info.id) {
                bail!(
                    "subvolume create completed but readback did not contain id {}",
                    info.id
                );
            }
            add_output("created", &path, info, after.len())
        }
        "delete_subvolume" => {
            let i: DeleteSubvolumeInput = serde_json::from_value(args.clone())?;
            let path = checked_path(&i.path, false)?;
            let _guard = mutation_lock()
                .lock()
                .map_err(|_| anyhow::anyhow!("btrfs mutation lock poisoned"))?;
            let info = backend.subvolume_info(&path)?;
            backend.delete_subvolume(&path)?;
            if backend.subvolume_lookup(&path).with_context(|| {
                "subvolume deletion returned successfully but absence could not be verified; deletion effect is indeterminate"
            })?.is_some() {
                bail!("subvolume delete returned but target remains present");
            }
            let remaining = backend
                .list_subvolumes(path.parent().unwrap())
                .context("subvolume was deleted but remaining-subvolume readback failed")?
                .len();
            Ok(serde_json::to_value(DeleteSubvolumeOutput {
                path: i.path,
                removed_subvolume_id: info.id,
                remaining_subvolumes: remaining as u64,
            })?)
        }
        "snapshot" => {
            let i: SnapshotInput = serde_json::from_value(args.clone())?;
            let src = checked_path(&i.source, true)?;
            let dst = checked_path(&i.destination, false)?;
            let parent = dst.parent().unwrap();
            if src == dst {
                bail!("source and destination must differ");
            }
            let _guard = mutation_lock()
                .lock()
                .map_err(|_| anyhow::anyhow!("btrfs mutation lock poisoned"))?;
            let src_fs = backend.filesystem(&src)?;
            let dst_fs = backend.filesystem(parent)?;
            if src_fs.uuid != dst_fs.uuid {
                bail!("snapshot source and destination must be on one filesystem");
            }
            let source = backend.subvolume_info(&src)?;
            backend.snapshot(&src, &dst, i.readonly)?;
            let info = backend.subvolume_info(&dst).context(
                "snapshot creation returned successfully but postcondition readback failed; snapshot state is indeterminate",
            )?;
            if info.parent_uuid.as_deref() != Some(source.uuid.as_str())
                || info.readonly != i.readonly
            {
                bail!(
                    "snapshot completed but readback does not match requested source/readonly state"
                );
            }
            let after = backend
                .list_subvolumes(parent)
                .context("snapshot was created but filesystem subvolume-count readback failed")?;
            add_output("snapshotted", &dst, info, after.len())
        }
        "list_subvolumes" => {
            let i: ListSubvolumesInput = serde_json::from_value(args.clone())?;
            let path = checked_path(&i.path, true)?;
            let fs = backend.filesystem(&path)?;
            let subvolumes = backend.list_subvolumes(&path)?;
            let total = subvolumes.len() as u64;
            Ok(serde_json::to_value(ListSubvolumesOutput {
                filesystem_uuid: fs.uuid,
                subvolumes,
                total,
                maximum_supported: None,
            })?)
        }
        "scrub_start" => {
            let i: ScrubStartInput = serde_json::from_value(args.clone())?;
            let path = checked_path(&i.path, true)?;
            let fs = backend.filesystem(&path)?;
            let devices = backend.scrub_start(&path)?;
            Ok(serde_json::to_value(ScrubOutput {
                filesystem_uuid: fs.uuid,
                state: ScrubState::Completed,
                devices,
            })?)
        }
        "scrub_status" => {
            let i: ScrubStatusInput = serde_json::from_value(args.clone())?;
            let path = checked_path(&i.path, true)?;
            let fs = backend.filesystem(&path)?;
            let devices = backend.scrub_status(&path)?;
            let state = if devices.is_empty() {
                ScrubState::Idle
            } else {
                ScrubState::Running
            };
            Ok(serde_json::to_value(ScrubOutput {
                filesystem_uuid: fs.uuid,
                state,
                devices,
            })?)
        }
        "balance_start" => {
            let i: BalanceStartInput = serde_json::from_value(args.clone())?;
            let path = checked_path(&i.path, true)?;
            let fs = backend.filesystem(&path)?;
            let progress = backend.balance_start(&path)?;
            Ok(serde_json::to_value(BalanceOutput {
                filesystem_uuid: fs.uuid,
                state: BalanceState::Completed,
                progress: Some(progress),
            })?)
        }
        "balance_status" => {
            let i: BalanceStatusInput = serde_json::from_value(args.clone())?;
            let path = checked_path(&i.path, true)?;
            let fs = backend.filesystem(&path)?;
            let status = backend.balance_status(&path)?;
            let (state, progress) = match status {
                Some((state, progress)) => (state, Some(progress)),
                None => (BalanceState::Idle, None),
            };
            Ok(serde_json::to_value(BalanceOutput {
                filesystem_uuid: fs.uuid,
                state,
                progress,
            })?)
        }
        "filesystem_df" => {
            let i: FilesystemDfInput = serde_json::from_value(args.clone())?;
            let path = checked_path(&i.path, true)?;
            let fs = backend.filesystem(&path)?;
            let spaces = backend.spaces(&path)?;
            let allocated_bytes =
                checked_sum("allocated bytes", spaces.iter().map(|s| s.total_bytes))?;
            let used_bytes = checked_sum("used bytes", spaces.iter().map(|s| s.used_bytes))?;
            Ok(serde_json::to_value(FilesystemDfOutput {
                filesystem_uuid: fs.uuid,
                spaces,
                allocated_bytes,
                used_bytes,
            })?)
        }
        "filesystem_usage" => {
            let i: FilesystemUsageInput = serde_json::from_value(args.clone())?;
            let path = checked_path(&i.path, true)?;
            let fs = backend.filesystem(&path)?;
            let devices = backend.devices(&path)?;
            let spaces = backend.spaces(&path)?;
            let device_total_bytes =
                checked_sum("device total bytes", devices.iter().map(|d| d.total_bytes))?;
            let allocated_bytes =
                checked_sum("allocated bytes", spaces.iter().map(|s| s.total_bytes))?;
            let used_bytes = checked_sum("used bytes", spaces.iter().map(|s| s.used_bytes))?;
            Ok(serde_json::to_value(FilesystemUsageOutput {
                filesystem_uuid: fs.uuid,
                generation: fs.generation,
                node_size: fs.node_size,
                sector_size: fs.sector_size,
                devices,
                spaces,
                device_total_bytes,
                allocated_bytes,
                used_bytes,
            })?)
        }
        "device_add" => device_mutation(backend, args, true),
        "device_remove" => device_mutation(backend, args, false),
        other => bail!("unknown btrfs method: {other}"),
    }
}

fn checked_sum(label: &str, mut values: impl Iterator<Item = u64>) -> Result<u64> {
    values.try_fold(0_u64, |total, value| {
        total
            .checked_add(value)
            .with_context(|| format!("{label} overflowed u64"))
    })
}

fn device_mutation(
    backend: &dyn BtrfsBackend,
    args: &serde_json::Value,
    add: bool,
) -> Result<serde_json::Value> {
    let (device_raw, path_raw) = if add {
        let i: DeviceAddInput = serde_json::from_value(args.clone())?;
        (i.device, i.path)
    } else {
        let i: DeviceRemoveInput = serde_json::from_value(args.clone())?;
        (i.device, i.path)
    };
    let device = checked_path(&device_raw, true)?;
    let path = checked_path(&path_raw, true)?;
    let _guard = mutation_lock()
        .lock()
        .map_err(|_| anyhow::anyhow!("btrfs mutation lock poisoned"))?;
    let fs = backend.filesystem(&path)?;
    let before = backend.devices(&path)?;
    let matched = backend.matching_device_id(&device, &before)?;
    if add {
        if !backend.is_block_device(&device)? {
            bail!("device must be an existing block device");
        }
        if matched.is_some() {
            bail!("device is already a member of the filesystem");
        }
        backend.device_add(&path, &device)?;
    } else {
        let id = matched.context("device is not a member of the filesystem")?;
        if before.len() <= 1 {
            bail!("cannot remove the last filesystem device");
        }
        backend.device_remove(&path, id)?;
    }
    let devices = backend.devices(&path)?;
    let present = backend.matching_device_id(&device, &devices)?.is_some();
    if present != add {
        bail!("device mutation completed but membership readback does not match request");
    }
    Ok(serde_json::to_value(DeviceMutationOutput {
        operation: if add { "added" } else { "removed" }.into(),
        filesystem_uuid: fs.uuid,
        device: device_raw,
        devices,
    })?)
}

pub async fn dispatch_btrfs_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let method = method.to_string();
    let args = args.clone();
    tokio::task::spawn_blocking(move || dispatch_with_backend(&NativeBtrfsBackend, &method, &args))
        .await
        .context("btrfs native operation task failed")?
}

pub struct BtrfsPlugin;
impl Default for BtrfsPlugin {
    fn default() -> Self {
        Self
    }
}
impl BtrfsPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for BtrfsPlugin {
    fn name(&self) -> &str {
        "btrfs"
    }
    fn version(&self) -> &str {
        "3.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(btrfs_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cap.storage.btrfs.balance.start@v1"
                    | "cap.storage.btrfs.balance.status@v1"
                    | "cap.storage.btrfs.device.add@v1"
                    | "cap.storage.btrfs.device.remove@v1"
                    | "cap.storage.btrfs.filesystem.df@v1"
                    | "cap.storage.btrfs.filesystem.usage@v1"
                    | "cap.storage.btrfs.scrub.start@v1"
                    | "cap.storage.btrfs.scrub.status@v1"
                    | "cap.storage.btrfs.snapshot.create@v1"
                    | "cap.storage.btrfs.subvolume.create@v1"
                    | "cap.storage.btrfs.subvolume.delete@v1"
                    | "cap.storage.btrfs.subvolume.list@v1"
            )
        }))
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().into(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }
    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }
    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().into(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(BtrfsState::default())?,
            backend_checkpoint: None,
        })
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

pub(crate) fn btrfs_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(BtrfsState)).expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "btrfs",
        "3.0.0",
        "Native Btrfs filesystem operations and send/receive deployment topology",
        &root,
    );
    schema.category = "infrastructure".into();
    macro_rules! method {
        ($name:literal, $input:ty, $output:ty, $effect:expr_2021, $cap:literal, $subid:literal) => {
            schema.methods.insert(
                $name.into(),
                super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
                    $input,
                    $output,
                >($name, $effect, false, $cap, $subid),
            );
            schema.capabilities.insert(
                $cap.into(),
                op_state_store::CapabilityDecl {
                    id: $cap.into(),
                    description: concat!("Grants: ", $name, ".").into(),
                },
            );
        };
    }
    method!(
        "create_subvolume",
        CreateSubvolumeInput,
        SubvolumeMutationOutput,
        SideEffect::Mutation,
        "cap.storage.btrfs.subvolume.create@v1",
        "mut.storage.btrfs.subvolume.create@v2"
    );
    method!(
        "delete_subvolume",
        DeleteSubvolumeInput,
        DeleteSubvolumeOutput,
        SideEffect::Mutation,
        "cap.storage.btrfs.subvolume.delete@v1",
        "mut.storage.btrfs.subvolume.delete@v2"
    );
    method!(
        "snapshot",
        SnapshotInput,
        SubvolumeMutationOutput,
        SideEffect::Mutation,
        "cap.storage.btrfs.snapshot.create@v1",
        "mut.storage.btrfs.snapshot.create@v2"
    );
    method!(
        "list_subvolumes",
        ListSubvolumesInput,
        ListSubvolumesOutput,
        SideEffect::Read,
        "cap.storage.btrfs.subvolume.list@v1",
        "obs.storage.btrfs.subvolume.list@v3"
    );
    method!(
        "scrub_start",
        ScrubStartInput,
        ScrubOutput,
        SideEffect::Mutation,
        "cap.storage.btrfs.scrub.start@v1",
        "mut.storage.btrfs.scrub.start@v2"
    );
    method!(
        "scrub_status",
        ScrubStatusInput,
        ScrubOutput,
        SideEffect::Read,
        "cap.storage.btrfs.scrub.status@v1",
        "obs.storage.btrfs.scrub.status@v2"
    );
    method!(
        "balance_start",
        BalanceStartInput,
        BalanceOutput,
        SideEffect::Mutation,
        "cap.storage.btrfs.balance.start@v1",
        "mut.storage.btrfs.balance.start@v2"
    );
    method!(
        "balance_status",
        BalanceStatusInput,
        BalanceOutput,
        SideEffect::Read,
        "cap.storage.btrfs.balance.status@v1",
        "obs.storage.btrfs.balance.status@v2"
    );
    method!(
        "filesystem_df",
        FilesystemDfInput,
        FilesystemDfOutput,
        SideEffect::Read,
        "cap.storage.btrfs.filesystem.df@v1",
        "obs.storage.btrfs.filesystem.df@v2"
    );
    method!(
        "filesystem_usage",
        FilesystemUsageInput,
        FilesystemUsageOutput,
        SideEffect::Read,
        "cap.storage.btrfs.filesystem.usage@v1",
        "obs.storage.btrfs.filesystem.usage@v2"
    );
    method!(
        "device_add",
        DeviceAddInput,
        DeviceMutationOutput,
        SideEffect::Mutation,
        "cap.storage.btrfs.device.add@v1",
        "mut.storage.btrfs.device.add@v2"
    );
    method!(
        "device_remove",
        DeviceRemoveInput,
        DeviceMutationOutput,
        SideEffect::Mutation,
        "cap.storage.btrfs.device.remove@v1",
        "mut.storage.btrfs.device.remove@v2"
    );
    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestState {
        subvolumes: Vec<SubvolumeRecord>,
        devices: Vec<DeviceRecord>,
    }

    struct TestBackend {
        state: Mutex<TestState>,
        effects: AtomicUsize,
        omit_created_readback: bool,
        hide_created_from_list: bool,
        fail_list_readback: bool,
        snapshot_parent_uuid_override: Option<String>,
        snapshot_readonly_override: Option<bool>,
        fail_lookup: bool,
        idle_balance: bool,
        backend_error: bool,
    }

    fn subvol(id: u64, name: &str, parent_uuid: Option<&str>, readonly: bool) -> SubvolumeRecord {
        SubvolumeRecord {
            id,
            name: name.into(),
            parent_id: 5,
            generation: 10,
            uuid: format!("00000000-0000-0000-0000-{id:012}"),
            parent_uuid: parent_uuid.map(str::to_string),
            received_uuid: None,
            readonly,
        }
    }

    impl TestBackend {
        fn new() -> Self {
            Self {
                state: Mutex::new(TestState {
                    subvolumes: vec![subvol(256, "source", None, false)],
                    devices: vec![
                        DeviceRecord {
                            id: 1,
                            uuid: "dev-1".into(),
                            path: "/dev/test1".into(),
                            total_bytes: 1000,
                            bytes_used: 400,
                        },
                        DeviceRecord {
                            id: 2,
                            uuid: "dev-2".into(),
                            path: "/dev/test2".into(),
                            total_bytes: 1000,
                            bytes_used: 300,
                        },
                    ],
                }),
                effects: AtomicUsize::new(0),
                omit_created_readback: false,
                hide_created_from_list: false,
                fail_list_readback: false,
                snapshot_parent_uuid_override: None,
                snapshot_readonly_override: None,
                fail_lookup: false,
                idle_balance: false,
                backend_error: false,
            }
        }

        fn with_subvolume_count(count: usize) -> Self {
            assert!(count > 0);
            let backend = Self::new();
            backend.state.lock().unwrap().subvolumes.extend(
                (1..count).map(|i| subvol(1000 + i as u64, &format!("existing-{i}"), None, false)),
            );
            backend
        }

        fn record(&self) -> Result<()> {
            self.effects.fetch_add(1, Ordering::SeqCst);
            if self.backend_error {
                bail!("fixture backend failure");
            }
            Ok(())
        }
    }

    impl BtrfsBackend for TestBackend {
        fn filesystem(&self, path: &Path) -> Result<FsIdentity> {
            if self.backend_error {
                bail!("fixture backend failure");
            }
            Ok(FsIdentity {
                uuid: if path.starts_with("/other") {
                    "other-fs-uuid"
                } else {
                    "fs-uuid"
                }
                .into(),
                generation: 42,
                node_size: 16_384,
                sector_size: 4096,
            })
        }
        fn list_subvolumes(&self, _path: &Path) -> Result<Vec<SubvolumeRecord>> {
            if self.fail_list_readback && self.effects.load(Ordering::SeqCst) > 0 {
                bail!("fixture list readback failure");
            }
            Ok(self
                .state
                .lock()
                .unwrap()
                .subvolumes
                .iter()
                .filter(|subvolume| !self.hide_created_from_list || subvolume.id != 300)
                .cloned()
                .collect())
        }
        fn subvolume_info(&self, path: &Path) -> Result<SubvolumeRecord> {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("source");
            self.state
                .lock()
                .unwrap()
                .subvolumes
                .iter()
                .find(|s| s.name == name)
                .cloned()
                .with_context(|| format!("subvolume {name} not found"))
        }
        fn subvolume_lookup(&self, path: &Path) -> Result<Option<SubvolumeRecord>> {
            if self.fail_lookup {
                bail!("fixture lookup permission failure");
            }
            Ok(self.subvolume_info(path).ok())
        }
        fn create_subvolume(&self, path: &Path) -> Result<()> {
            self.record()?;
            if !self.omit_created_readback {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                self.state
                    .lock()
                    .unwrap()
                    .subvolumes
                    .push(subvol(300, &name, None, false));
            }
            Ok(())
        }
        fn delete_subvolume(&self, path: &Path) -> Result<()> {
            self.record()?;
            let name = path.file_name().unwrap().to_string_lossy();
            self.state
                .lock()
                .unwrap()
                .subvolumes
                .retain(|s| s.name != name);
            Ok(())
        }
        fn snapshot(&self, source: &Path, destination: &Path, readonly: bool) -> Result<()> {
            self.record()?;
            if self.omit_created_readback {
                return Ok(());
            }
            let source_uuid = self.subvolume_info(source)?.uuid;
            let name = destination
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            self.state.lock().unwrap().subvolumes.push(subvol(
                301,
                &name,
                Some(
                    self.snapshot_parent_uuid_override
                        .as_deref()
                        .unwrap_or(&source_uuid),
                ),
                self.snapshot_readonly_override.unwrap_or(readonly),
            ));
            Ok(())
        }
        fn scrub_start(&self, _path: &Path) -> Result<Vec<ScrubProgressRecord>> {
            self.record()?;
            Ok(vec![ScrubProgressRecord {
                device_id: 1,
                data_bytes_scrubbed: 100,
                ..Default::default()
            }])
        }
        fn scrub_status(&self, _path: &Path) -> Result<Vec<ScrubProgressRecord>> {
            Ok(vec![ScrubProgressRecord {
                device_id: 1,
                data_bytes_scrubbed: 50,
                ..Default::default()
            }])
        }
        fn balance_start(&self, _path: &Path) -> Result<BalanceProgressRecord> {
            self.record()?;
            Ok(BalanceProgressRecord {
                expected_chunks: 3,
                considered_chunks: 3,
                completed_chunks: 2,
            })
        }
        fn balance_status(
            &self,
            _path: &Path,
        ) -> Result<Option<(BalanceState, BalanceProgressRecord)>> {
            if self.idle_balance {
                return Ok(None);
            }
            Ok(Some((
                BalanceState::Running,
                BalanceProgressRecord {
                    expected_chunks: 3,
                    considered_chunks: 2,
                    completed_chunks: 1,
                },
            )))
        }
        fn spaces(&self, _path: &Path) -> Result<Vec<SpaceRecord>> {
            Ok(vec![SpaceRecord {
                flags: 1,
                total_bytes: 800,
                used_bytes: 500,
            }])
        }
        fn devices(&self, _path: &Path) -> Result<Vec<DeviceRecord>> {
            Ok(self.state.lock().unwrap().devices.clone())
        }
        fn is_block_device(&self, _path: &Path) -> Result<bool> {
            Ok(true)
        }
        fn matching_device_id(
            &self,
            device: &Path,
            devices: &[DeviceRecord],
        ) -> Result<Option<u64>> {
            let device = if device == Path::new("/dev/by-id/test2") {
                Path::new("/dev/test2")
            } else {
                device
            };
            Ok(devices
                .iter()
                .find(|record| Path::new(&record.path) == device)
                .map(|record| record.id))
        }
        fn device_add(&self, _path: &Path, device: &Path) -> Result<()> {
            self.record()?;
            self.state.lock().unwrap().devices.push(DeviceRecord {
                id: 3,
                uuid: "dev-3".into(),
                path: device.display().to_string(),
                total_bytes: 1000,
                bytes_used: 0,
            });
            Ok(())
        }
        fn device_remove(&self, _path: &Path, device_id: u64) -> Result<()> {
            self.record()?;
            self.state
                .lock()
                .unwrap()
                .devices
                .retain(|d| d.id != device_id);
            Ok(())
        }
    }

    #[test]
    fn all_twelve_declared_methods_execute_against_injected_backend() {
        let backend = TestBackend::new();
        let cases = [
            ("create_subvolume", serde_json::json!({"path":"/mnt/new"})),
            (
                "snapshot",
                serde_json::json!({"source":"/mnt/source","destination":"/mnt/snap","readonly":true}),
            ),
            ("list_subvolumes", serde_json::json!({"path":"/mnt"})),
            ("scrub_start", serde_json::json!({"path":"/mnt"})),
            ("scrub_status", serde_json::json!({"path":"/mnt"})),
            ("balance_start", serde_json::json!({"path":"/mnt"})),
            ("balance_status", serde_json::json!({"path":"/mnt"})),
            ("filesystem_df", serde_json::json!({"path":"/mnt"})),
            ("filesystem_usage", serde_json::json!({"path":"/mnt"})),
            (
                "device_add",
                serde_json::json!({"device":"/dev/test3","path":"/mnt"}),
            ),
            (
                "device_remove",
                serde_json::json!({"device":"/dev/test3","path":"/mnt"}),
            ),
            ("delete_subvolume", serde_json::json!({"path":"/mnt/new"})),
        ];
        for (method, args) in cases {
            let output = dispatch_with_backend(&backend, method, &args).unwrap();
            assert!(
                output.is_object(),
                "{method}: typed method object output: {output}"
            );
            match method {
                "create_subvolume" => {
                    assert_eq!(output["operation"], "created");
                    assert_eq!(output["path"], "/mnt/new");
                    assert_eq!(output["subvolume"]["id"], 300);
                    assert_eq!(output["subvolume"]["name"], "new");
                    assert_eq!(
                        output["subvolume"]["uuid"],
                        "00000000-0000-0000-0000-000000000300"
                    );
                    assert_eq!(output["total_subvolumes"], 2);
                    assert!(
                        backend
                            .state
                            .lock()
                            .unwrap()
                            .subvolumes
                            .iter()
                            .any(|subvolume| subvolume.name == "new")
                    );
                }
                "snapshot" => {
                    assert_eq!(output["operation"], "snapshotted");
                    assert_eq!(output["path"], "/mnt/snap");
                    assert_eq!(output["subvolume"]["id"], 301);
                    assert_eq!(
                        output["subvolume"]["parent_uuid"],
                        "00000000-0000-0000-0000-000000000256"
                    );
                    assert_eq!(output["subvolume"]["readonly"], true);
                    assert_eq!(output["total_subvolumes"], 3);
                    assert!(
                        backend
                            .state
                            .lock()
                            .unwrap()
                            .subvolumes
                            .iter()
                            .any(|subvolume| subvolume.name == "snap" && subvolume.readonly)
                    );
                }
                "list_subvolumes" => {
                    assert_eq!(output["filesystem_uuid"], "fs-uuid");
                    assert_eq!(output["total"], 3);
                    assert_eq!(
                        output.get("maximum_supported"),
                        Some(&serde_json::Value::Null)
                    );
                    let subvolumes = output["subvolumes"].as_array().unwrap();
                    assert_eq!(subvolumes.len(), 3);
                    assert_eq!(subvolumes[0]["name"], "source");
                    assert_eq!(subvolumes[1]["name"], "new");
                    assert_eq!(subvolumes[2]["name"], "snap");
                }
                "scrub_start" => {
                    assert_eq!(output["filesystem_uuid"], "fs-uuid");
                    assert_eq!(output["state"], "completed");
                    assert_eq!(output["devices"][0]["device_id"], 1);
                    assert_eq!(output["devices"][0]["data_bytes_scrubbed"], 100);
                    assert_eq!(output["devices"][0]["read_errors"], 0);
                }
                "scrub_status" => {
                    assert_eq!(output["filesystem_uuid"], "fs-uuid");
                    assert_eq!(output["state"], "running");
                    assert_eq!(output["devices"][0]["device_id"], 1);
                    assert_eq!(output["devices"][0]["data_bytes_scrubbed"], 50);
                }
                "balance_start" => {
                    assert_eq!(output["filesystem_uuid"], "fs-uuid");
                    assert_eq!(output["state"], "completed");
                    assert_eq!(output["progress"]["expected_chunks"], 3);
                    assert_eq!(output["progress"]["considered_chunks"], 3);
                    assert_eq!(output["progress"]["completed_chunks"], 2);
                }
                "balance_status" => {
                    assert_eq!(output["filesystem_uuid"], "fs-uuid");
                    assert_eq!(output["state"], "running");
                    assert_eq!(output["progress"]["expected_chunks"], 3);
                    assert_eq!(output["progress"]["considered_chunks"], 2);
                    assert_eq!(output["progress"]["completed_chunks"], 1);
                }
                "filesystem_df" => {
                    assert_eq!(output["filesystem_uuid"], "fs-uuid");
                    assert_eq!(output["spaces"][0]["flags"], 1);
                    assert_eq!(output["spaces"][0]["total_bytes"], 800);
                    assert_eq!(output["spaces"][0]["used_bytes"], 500);
                    assert_eq!(output["allocated_bytes"], 800);
                    assert_eq!(output["used_bytes"], 500);
                }
                "filesystem_usage" => {
                    assert_eq!(output["filesystem_uuid"], "fs-uuid");
                    assert_eq!(output["generation"], 42);
                    assert_eq!(output["node_size"], 16_384);
                    assert_eq!(output["sector_size"], 4096);
                    assert_eq!(output["device_total_bytes"], 2000);
                    assert_eq!(output["allocated_bytes"], 800);
                    assert_eq!(output["used_bytes"], 500);
                    assert_eq!(output["devices"].as_array().unwrap().len(), 2);
                    assert_eq!(output["devices"][0]["path"], "/dev/test1");
                    assert_eq!(output["devices"][1]["bytes_used"], 300);
                }
                "device_add" => {
                    assert_eq!(output["operation"], "added");
                    assert_eq!(output["filesystem_uuid"], "fs-uuid");
                    assert_eq!(output["device"], "/dev/test3");
                    assert_eq!(output["devices"].as_array().unwrap().len(), 3);
                    assert!(
                        output["devices"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|device| device["path"] == "/dev/test3" && device["id"] == 3)
                    );
                }
                "device_remove" => {
                    assert_eq!(output["operation"], "removed");
                    assert_eq!(output["filesystem_uuid"], "fs-uuid");
                    assert_eq!(output["device"], "/dev/test3");
                    assert_eq!(output["devices"].as_array().unwrap().len(), 2);
                    assert!(
                        output["devices"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .all(|device| device["path"] != "/dev/test3")
                    );
                }
                "delete_subvolume" => {
                    assert_eq!(output["path"], "/mnt/new");
                    assert_eq!(output["removed_subvolume_id"], 300);
                    assert_eq!(output["remaining_subvolumes"], 2);
                    assert!(
                        backend
                            .state
                            .lock()
                            .unwrap()
                            .subvolumes
                            .iter()
                            .all(|subvolume| subvolume.name != "new")
                    );
                }
                _ => unreachable!("fixture lists every declared btrfs method"),
            }
        }
        assert_eq!(backend.effects.load(Ordering::SeqCst), 7);
    }

    #[test]
    fn invalid_arguments_are_rejected_before_any_effect() {
        let backend = TestBackend::with_subvolume_count(6);
        for (method, args) in [
            ("create_subvolume", serde_json::json!({"path":"relative"})),
            ("create_subvolume", serde_json::json!({"path":"/"})),
            (
                "snapshot",
                serde_json::json!({"source":"/mnt/source","destination":"/mnt/../snap"}),
            ),
            (
                "snapshot",
                serde_json::json!({"source":"/mnt/source","destination":"/mnt/source"}),
            ),
            (
                "device_add",
                serde_json::json!({"device":"dev/test3","path":"/mnt"}),
            ),
            ("delete_subvolume", serde_json::json!({"path":"/"})),
            (
                "balance_start",
                serde_json::json!({"path":"/mnt","unknown":true}),
            ),
        ] {
            assert!(dispatch_with_backend(&backend, method, &args).is_err());
        }
        assert_eq!(backend.effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn create_subvolume_accepts_counts_above_the_withdrawn_cap() {
        for count in [6, 3842] {
            let backend = TestBackend::with_subvolume_count(count);
            let output = dispatch_with_backend(
                &backend,
                "create_subvolume",
                &serde_json::json!({"path":"/mnt/new"}),
            )
            .unwrap();
            assert_eq!(output["operation"], "created");
            assert_eq!(output["total_subvolumes"], (count + 1) as u64);
            assert_eq!(output["subvolume"]["name"], "new");
            assert_eq!(backend.effects.load(Ordering::SeqCst), 1);
            assert_eq!(backend.state.lock().unwrap().subvolumes.len(), count + 1);
        }
    }

    #[test]
    fn snapshot_accepts_counts_above_the_withdrawn_cap() {
        for count in [6, 3842] {
            for readonly in [false, true] {
                let backend = TestBackend::with_subvolume_count(count);
                let output = dispatch_with_backend(
                    &backend,
                    "snapshot",
                    &serde_json::json!({
                        "source":"/mnt/source", "destination":"/mnt/snap", "readonly":readonly,
                    }),
                )
                .unwrap();
                assert_eq!(output["operation"], "snapshotted");
                assert_eq!(output["total_subvolumes"], (count + 1) as u64);
                assert_eq!(output["subvolume"]["readonly"], readonly);
                assert_eq!(
                    output["subvolume"]["parent_uuid"],
                    "00000000-0000-0000-0000-000000000256"
                );
                assert_eq!(backend.effects.load(Ordering::SeqCst), 1);
                assert_eq!(backend.state.lock().unwrap().subvolumes.len(), count + 1);
            }
        }
    }

    #[test]
    fn state_and_list_explicitly_report_no_application_count_cap() {
        let state = serde_json::to_value(BtrfsState::default()).unwrap();
        assert_eq!(
            state.get("maximum_subvolumes"),
            Some(&serde_json::Value::Null)
        );
        let backend = TestBackend::with_subvolume_count(3842);
        let output = dispatch_with_backend(
            &backend,
            "list_subvolumes",
            &serde_json::json!({"path":"/mnt"}),
        )
        .unwrap();
        assert_eq!(
            output.get("maximum_supported"),
            Some(&serde_json::Value::Null)
        );
        assert_eq!(output["total"], 3842);
        assert_eq!(output["subvolumes"].as_array().unwrap().len(), 3842);
        assert_eq!(backend.effects.load(Ordering::SeqCst), 0);
        let typed: ListSubvolumesOutput = serde_json::from_value(output).unwrap();
        assert_eq!(typed.maximum_supported, None);
    }

    #[test]
    fn snapshot_rejects_cross_filesystem_destination_before_effect() {
        let backend = TestBackend::with_subvolume_count(6);
        let error = dispatch_with_backend(
            &backend,
            "snapshot",
            &serde_json::json!({"source":"/mnt/source", "destination":"/other/snap"}),
        )
        .unwrap_err();
        assert!(error.to_string().contains("must be on one filesystem"));
        assert_eq!(backend.effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn create_still_requires_the_created_subvolume_in_filesystem_readback() {
        let mut backend = TestBackend::with_subvolume_count(6);
        backend.hide_created_from_list = true;
        let error = dispatch_with_backend(
            &backend,
            "create_subvolume",
            &serde_json::json!({"path":"/mnt/new"}),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("readback did not contain id 300")
        );
        assert_eq!(backend.effects.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn snapshot_still_requires_matching_postcondition_readback() {
        for failure in ["missing", "parent", "readonly"] {
            let mut backend = TestBackend::with_subvolume_count(6);
            match failure {
                "missing" => backend.omit_created_readback = true,
                "parent" => backend.snapshot_parent_uuid_override = Some("wrong-parent".into()),
                "readonly" => backend.snapshot_readonly_override = Some(false),
                _ => unreachable!(),
            }
            let error = dispatch_with_backend(
                &backend,
                "snapshot",
                &serde_json::json!({"source":"/mnt/source", "destination":"/mnt/snap", "readonly":true}),
            )
            .unwrap_err();
            let expected = if failure == "missing" {
                "postcondition readback failed"
            } else {
                "does not match requested source/readonly state"
            };
            assert!(error.to_string().contains(expected), "{failure}: {error}");
            assert_eq!(backend.effects.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn creation_still_requires_filesystem_count_readback_after_effect() {
        for (method, args) in [
            ("create_subvolume", serde_json::json!({"path":"/mnt/new"})),
            (
                "snapshot",
                serde_json::json!({"source":"/mnt/source", "destination":"/mnt/snap"}),
            ),
        ] {
            let mut backend = TestBackend::with_subvolume_count(6);
            backend.fail_list_readback = true;
            let error = dispatch_with_backend(&backend, method, &args).unwrap_err();
            assert!(format!("{error:#}").contains("fixture list readback failure"));
            assert_eq!(backend.effects.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn missing_postcondition_and_backend_failures_are_errors() {
        let mut backend = TestBackend::new();
        backend.omit_created_readback = true;
        let error = dispatch_with_backend(
            &backend,
            "create_subvolume",
            &serde_json::json!({"path":"/mnt/missing"}),
        )
        .unwrap_err();
        assert!(error.to_string().contains("not found"));
        assert!(
            backend
                .state
                .lock()
                .unwrap()
                .subvolumes
                .iter()
                .all(|subvolume| subvolume.name != "missing")
        );

        let mut failing = TestBackend::new();
        failing.backend_error = true;
        let error =
            dispatch_with_backend(&failing, "scrub_start", &serde_json::json!({"path":"/mnt"}))
                .unwrap_err();
        assert!(error.to_string().contains("fixture backend failure"));
    }

    #[test]
    fn delete_provider_error_is_not_misreported_as_absence() {
        let mut backend = TestBackend::new();
        backend
            .state
            .lock()
            .unwrap()
            .subvolumes
            .push(subvol(300, "delete-me", None, false));
        backend.fail_lookup = true;
        let error = dispatch_with_backend(
            &backend,
            "delete_subvolume",
            &serde_json::json!({"path":"/mnt/delete-me"}),
        )
        .unwrap_err();
        assert!(error.to_string().contains("absence could not be verified"));
        assert_eq!(backend.effects.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn idle_balance_has_no_fabricated_progress() {
        let mut backend = TestBackend::new();
        backend.idle_balance = true;
        let output = dispatch_with_backend(
            &backend,
            "balance_status",
            &serde_json::json!({"path":"/mnt"}),
        )
        .unwrap();
        assert_eq!(output["state"], "idle");
        assert!(output["progress"].is_null());
    }

    #[test]
    fn device_membership_uses_provider_identity_across_path_aliases() {
        let backend = TestBackend::new();
        let output = dispatch_with_backend(
            &backend,
            "device_remove",
            &serde_json::json!({"device":"/dev/by-id/test2","path":"/mnt"}),
        )
        .unwrap();
        assert_eq!(output["operation"], "removed");
        assert!(
            output["devices"]
                .as_array()
                .unwrap()
                .iter()
                .all(|device| device["id"] != 2)
        );
    }

    #[test]
    fn aggregate_byte_counts_reject_overflow() {
        let error = checked_sum("allocated bytes", [u64::MAX, 1].into_iter()).unwrap_err();
        assert!(error.to_string().contains("overflowed u64"));
    }

    #[test]
    fn schema_and_dispatch_cover_the_same_twelve_methods() {
        let expected = BTreeSet::from([
            "create_subvolume",
            "delete_subvolume",
            "snapshot",
            "list_subvolumes",
            "scrub_start",
            "scrub_status",
            "balance_start",
            "balance_status",
            "filesystem_df",
            "filesystem_usage",
            "device_add",
            "device_remove",
        ]);
        let schema = btrfs_schema();
        assert_eq!(BtrfsPlugin::new().version(), "3.0.0");
        assert_eq!(schema.version, "3.0.0");
        assert_eq!(
            schema.methods["list_subvolumes"].subid,
            "obs.storage.btrfs.subvolume.list@v3"
        );
        let actual = schema
            .methods
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, expected);
        assert!(
            schema
                .methods
                .values()
                .all(|m| m.returns.is_some() && m.args["type"] == "object")
        );
    }
}

inventory::submit! { crate::default_registry::PluginReg::new("btrfs", |_ctx| std::sync::Arc::new(BtrfsPlugin::new())) }

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "btrfs",
        contract_sha256: "9d26885d737184dd4f730c658c63c0d3740f4bca1f6001cf7abc5f567a949b1d",
        annotations_json: r####"{
"group#38bc6a07ee9b17645cc033b14f6c1be92b0eec72d1044ffb5bb95941112aeea1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"38bc6a07ee9b17645cc033b14f6c1be92b0eec72d1044ffb5bb95941112aeea1","st":[57,900,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/id","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/id","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/id"]},
"group#cc1cb2c37557c288b65c77e9ee977375162855f2902c5c92ca399650b3100dee":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc1cb2c37557c288b65c77e9ee977375162855f2902c5c92ca399650b3100dee","st":[66,490,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/name","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/name","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/name"]},
"group#442ca42e5a3ad497d6dd409338581c433e9fa0ccbcff38580bc87027636ffcdb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"442ca42e5a3ad497d6dd409338581c433e9fa0ccbcff38580bc87027636ffcdb","st":[57,850,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/parent_id","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/parent_id","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/parent_id"]},
"group#97d12be9ad79842b8d879bc97fce4f1e141891df68d138774ac4aeb1a79c9ecc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97d12be9ad79842b8d879bc97fce4f1e141891df68d138774ac4aeb1a79c9ecc","st":[30,550,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/generation","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/generation","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/generation"]},
"group#770fee4cf216a4f9b8612f46aaa5f58fc0732157e34d1190434430e65394a6fd":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_221","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"770fee4cf216a4f9b8612f46aaa5f58fc0732157e34d1190434430e65394a6fd","st":[74,960,1],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/uuid"]},
"group#1d8ce004c9617e59260acf451daf426f7625b87f44681cf9916bccaf4c1eca76":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_6","chunk_sha256":"e267eca32b11ed9a03ee2e15e129946235e5c5ac6e5c54ecfd9525eb742d42ab","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1d8ce004c9617e59260acf451daf426f7625b87f44681cf9916bccaf4c1eca76","st":[74,860,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/parent_uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/parent_uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/parent_uuid"]},
"group#eb614dd85832d044b448187ca423ce523b7631c4ee787716422133d1f894c7bc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"eb614dd85832d044b448187ca423ce523b7631c4ee787716422133d1f894c7bc","st":[74,890,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/received_uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/received_uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/received_uuid"]},
"group#e22988cec85f974f605032c85c459e1ae99a16cfca6614acf8acbfc946e9ae1b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e22988cec85f974f605032c85c459e1ae99a16cfca6614acf8acbfc946e9ae1b","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/readonly","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/readonly","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/readonly"]},
"group#6e2c1f375a91c796c60859bd04eb3f6c22a1b401f73a77b1ba7ed278df16e977":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e2c1f375a91c796c60859bd04eb3f6c22a1b401f73a77b1ba7ed278df16e977","st":[8,980,3],"unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/maximum_supported"]},
"group#ff6002464898dd559bb55a513348b95ff2d81567ba724316c54398284186e4c3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff6002464898dd559bb55a513348b95ff2d81567ba724316c54398284186e4c3","st":[57,730,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/device_id","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/device_id"]},
"group#70950e6b23504bbf699dfb6b6e30a5d52d4f1296a85bf18ddae48663f85c913e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"70950e6b23504bbf699dfb6b6e30a5d52d4f1296a85bf18ddae48663f85c913e","st":[62,600,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/data_bytes_scrubbed","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/data_bytes_scrubbed"]},
"group#5270fd85e20aa602f4f7a73640b3bf41315e0247ea74b579a6e9d5ff110d9d03":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5270fd85e20aa602f4f7a73640b3bf41315e0247ea74b579a6e9d5ff110d9d03","st":[62,600,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/tree_bytes_scrubbed","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/tree_bytes_scrubbed"]},
"group#e1205e7e82058de3601d8dc5cf58f9a9e6c305e86e79914003c8b9bc702a2c51":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e1205e7e82058de3601d8dc5cf58f9a9e6c305e86e79914003c8b9bc702a2c51","st":[8,590,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/read_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/read_errors"]},
"group#7eb82de3e15a4dbd86d8e29f8cb05ddd381f79d02f84c53b5efffdfc0d2ffdae":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7eb82de3e15a4dbd86d8e29f8cb05ddd381f79d02f84c53b5efffdfc0d2ffdae","st":[8,710,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/checksum_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/checksum_errors"]},
"group#dd3747d552607f0ffe9e69c169f0fd37e06f3ddb7ca2d07b54496b2f59d56cf9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"dd3747d552607f0ffe9e69c169f0fd37e06f3ddb7ca2d07b54496b2f59d56cf9","st":[8,570,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/verify_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/verify_errors"]},
"group#f86f83bd0ca0ced8a472afa29265189ad0d3d68220fa94ccdd873d216f130efc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f86f83bd0ca0ced8a472afa29265189ad0d3d68220fa94ccdd873d216f130efc","st":[8,750,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/uncorrectable_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/uncorrectable_errors"]},
"group#3340941c7841b3437c8b1cff0e2b82160217321eb29eba437f6c493f37a0816f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3340941c7841b3437c8b1cff0e2b82160217321eb29eba437f6c493f37a0816f","st":[8,660,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/corrected_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/corrected_errors"]},
"group#e481982062bd676bb5d380aa6d784f69546b26d0a65db914e39cb4ca9732c546":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e481982062bd676bb5d380aa6d784f69546b26d0a65db914e39cb4ca9732c546","st":[8,760,3],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/expected_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/expected_chunks"]},
"group#bfa4f29efbf637c506a8fe0d630d941e11ad51e5eb0fafd76fb09ed964696cbf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bfa4f29efbf637c506a8fe0d630d941e11ad51e5eb0fafd76fb09ed964696cbf","st":[8,740,3],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/considered_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/considered_chunks"]},
"group#ffe16c55d00a274a9c33e29bd110b2cb9ec79475b781d654a706c99338a7819e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ffe16c55d00a274a9c33e29bd110b2cb9ec79475b781d654a706c99338a7819e","st":[8,810,3],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/completed_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/completed_chunks"]},
"group#bfd651adf2efd87644fa4b8239613efa2afb1dffe4946d6cd68d1dfdb1f4cdcd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfd651adf2efd87644fa4b8239613efa2afb1dffe4946d6cd68d1dfdb1f4cdcd","st":[30,910,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/flags","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/flags"]},
"group#a32c117cf75c6b145d736fcba36d7e07d03bcf427fe05a925a581ea692b383aa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a32c117cf75c6b145d736fcba36d7e07d03bcf427fe05a925a581ea692b383aa","st":[62,780,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/total_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/total_bytes"]},
"group#7ba5e4f41e64d40ea94f6764241f2f3fca1f62edf31a0920e23aa40caa0573f5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7ba5e4f41e64d40ea94f6764241f2f3fca1f62edf31a0920e23aa40caa0573f5","st":[62,780,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/used_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/used_bytes"]},
"group#2d5c29790a5efa2c9c1b586daa507b246b51e0e77dc8d17dc686d84553e3e9fb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2d5c29790a5efa2c9c1b586daa507b246b51e0e77dc8d17dc686d84553e3e9fb","st":[57,960,3],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/id","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/id","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/id"]},
"group#f1597b4291aa6d4b4ae628ae4c4d116c1fb0541f25097ea1d4a1f792b75cf54e":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_138","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"f1597b4291aa6d4b4ae628ae4c4d116c1fb0541f25097ea1d4a1f792b75cf54e","st":[74,960,1],"unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/uuid","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/uuid","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/uuid"]},
"group#d93326c3247143b489d434aee3cac33224c9f429f6a017759c6abd6f1d81c543":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d93326c3247143b489d434aee3cac33224c9f429f6a017759c6abd6f1d81c543","st":[22,850,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/path","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/path","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/path"]},
"group#8bdec2d2d0f8d28c0cd16a9ab2bc0ea8f5b148c711ad5f3bd7a54edcf38d5d4b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8bdec2d2d0f8d28c0cd16a9ab2bc0ea8f5b148c711ad5f3bd7a54edcf38d5d4b","st":[62,820,3],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/total_bytes","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/total_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/total_bytes"]},
"group#8a4ea39e69b029e4c5a2d860ef5f52b5132636d3686b4ed1cd9644f66dabc4bf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8a4ea39e69b029e4c5a2d860ef5f52b5132636d3686b4ed1cd9644f66dabc4bf","st":[62,720,3],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/bytes_used","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/bytes_used","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/bytes_used"]},
"group#799e7dfb36aaf38691eb7c8e84a9b9506b17e1ff9a4654e2544c2b5fe13d882d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"799e7dfb36aaf38691eb7c8e84a9b9506b17e1ff9a4654e2544c2b5fe13d882d","st":[8,950,3],"unstructured":"no","targets":["state#/fields/maximum_subvolumes"]},
"group#ba1c83d7bc9c2450e4577c8f2a5183865511dcb01cb9406a2e9495be397ae193":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba1c83d7bc9c2450e4577c8f2a5183865511dcb01cb9406a2e9495be397ae193","st":[70,420,3],"unstructured":"yes","targets":["state#/fields/deployment_transport"]},
"group#ee4f170e81f7f20e43caea6d5d5c0b1bdbb7f7030ce2e6076c829ea1c769b2d3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ee4f170e81f7f20e43caea6d5d5c0b1bdbb7f7030ce2e6076c829ea1c769b2d3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:balance_start#/methods/balance_start/args"]},
"group#8d5e48f4a683b4d66be74a915ae721fd56a6fa2cda3238f20a3b89eee4314ad2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d5e48f4a683b4d66be74a915ae721fd56a6fa2cda3238f20a3b89eee4314ad2","st":[58,1000,2],"unstructured":"no","targets":["method_input:balance_start#/methods/balance_start/args/additionalProperties"]},
"group#315dda6b089825c52864bd44cfeaee002afb3e85ff2d5c33bd0e55b883c1220a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"315dda6b089825c52864bd44cfeaee002afb3e85ff2d5c33bd0e55b883c1220a","st":[22,990,3],"unstructured":"yes","targets":["method_input:balance_start#/methods/balance_start/args/properties/path"]},
"group#6566c5334e34fa72a8ef1f993d29c96988322ba1cc99d5047981039351dbfed4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6566c5334e34fa72a8ef1f993d29c96988322ba1cc99d5047981039351dbfed4","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns"]},
"group#13149b29ae5df120d310e9e123938b4f83e6b0bc1a24d046cd04a2e381d8151a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"13149b29ae5df120d310e9e123938b4f83e6b0bc1a24d046cd04a2e381d8151a","st":[65,960,3],"unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord"]},
"group#0f723ed714c1675bb636dfaf0850c98ffdcf114e2461973c3d99317687e9f77d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f723ed714c1675bb636dfaf0850c98ffdcf114e2461973c3d99317687e9f77d","st":[58,1000,2],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/additionalProperties","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/additionalProperties"]},
"group#53677a41993acdb58821f390915c29bf42efd4e14f92f6868b98d0f5baa64b97":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"53677a41993acdb58821f390915c29bf42efd4e14f92f6868b98d0f5baa64b97","st":[64,980,3],"unstructured":"yes","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceState","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceState"]},
"group#8202e82ced4172f76ffddeb3ad93ed17fc1b6c3f9ea10a54b65727294ef55d0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8202e82ced4172f76ffddeb3ad93ed17fc1b6c3f9ea10a54b65727294ef55d0a","st":[58,1000,2],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/additionalProperties"]},
"group#49cd727fa73ee46a9ccaff7d20666855020d3b5b90fa794f54c03aaa23d8931c":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_31","chunk_sha256":"1cfa57c132582fb7f8300b7a10f7b36f7d0630e288f50ebf70607b0688d04bf5","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"49cd727fa73ee46a9ccaff7d20666855020d3b5b90fa794f54c03aaa23d8931c","st":[74,600,3],"unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/properties/filesystem_uuid"]},
"group#0668968205a2ca6bd9c8358dac93af5c057b0ff6e9074b5710ab427448a6b886":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0668968205a2ca6bd9c8358dac93af5c057b0ff6e9074b5710ab427448a6b886","st":[65,560,3],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress"]},
"group#8bff65808f02342d54a9201c3ee6da9ec1ef2022865ce88293a43e5a32a3bb00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bff65808f02342d54a9201c3ee6da9ec1ef2022865ce88293a43e5a32a3bb00","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress/anyOf/0"]},
"group#b6602e67dddc020e4398fcce88daee57a46bb49b91efdd92be45d4955f64a2e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6602e67dddc020e4398fcce88daee57a46bb49b91efdd92be45d4955f64a2e0","st":[40,1000,2],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress/anyOf/1"]},
"group#6f16b78b3bda5fe536b0b5e4290f4f08d46ae08817c563d1921dee4e126392be":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6f16b78b3bda5fe536b0b5e4290f4f08d46ae08817c563d1921dee4e126392be","st":[64,900,3],"unstructured":"yes","targets":["method_result:balance_start#/methods/balance_start/returns/properties/state"]},
"group#3f1ed1fe7f8ac8c11d0ea1878ee1cfe94b181932a2ceda2544ee8cd82c5a9bf8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3f1ed1fe7f8ac8c11d0ea1878ee1cfe94b181932a2ceda2544ee8cd82c5a9bf8","st":[65,1000,2],"unstructured":"no","targets":["method_input:balance_status#/methods/balance_status/args"]},
"group#695c76c232e44f40d5391fdd0918c8323972b3b72c30bbd480b36cdc3eabb2eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"695c76c232e44f40d5391fdd0918c8323972b3b72c30bbd480b36cdc3eabb2eb","st":[58,1000,2],"unstructured":"no","targets":["method_input:balance_status#/methods/balance_status/args/additionalProperties"]},
"group#0b6e0942bf0ce8246e1cabf8d37ddb101f7f88963e3d7e983e06d386958e2ed8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b6e0942bf0ce8246e1cabf8d37ddb101f7f88963e3d7e983e06d386958e2ed8","st":[22,990,3],"unstructured":"yes","targets":["method_input:balance_status#/methods/balance_status/args/properties/path"]},
"group#a1c6bf6d51d4f6f5d964c8a19b60b99e22167b6e3c26f1ab80740cb9f73e05b4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a1c6bf6d51d4f6f5d964c8a19b60b99e22167b6e3c26f1ab80740cb9f73e05b4","st":[65,1000,2],"unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns"]},
"group#72921827494a0b40850469d091a58f827fa03cfa51b35fa5560472f0c436e2e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72921827494a0b40850469d091a58f827fa03cfa51b35fa5560472f0c436e2e1","st":[58,1000,2],"unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/additionalProperties"]},
"group#8bbf7a2d7651999414e39b13c306ae5f43c317fcc34e817d498e837cfd79f88b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8bbf7a2d7651999414e39b13c306ae5f43c317fcc34e817d498e837cfd79f88b","st":[74,590,3],"unstructured":"yes","targets":["method_result:balance_status#/methods/balance_status/returns/properties/filesystem_uuid"]},
"group#3868f025110d712408564a875cb2222a95ff7801bb9a046944b3ec384804771f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3868f025110d712408564a875cb2222a95ff7801bb9a046944b3ec384804771f","st":[65,820,3],"unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress"]},
"group#78c8a827dd92433d9c614a5a13a4384525b5d246de6c3482e02e0e66f983e2f2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78c8a827dd92433d9c614a5a13a4384525b5d246de6c3482e02e0e66f983e2f2","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress/anyOf/0"]},
"group#3eb23633ed6f11380ad33bf527d46a1a6421dcab9faf70449a9255a67ce78edf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3eb23633ed6f11380ad33bf527d46a1a6421dcab9faf70449a9255a67ce78edf","st":[40,1000,2],"unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress/anyOf/1"]},
"group#003b59d6ac5be054891ca64ec7dbdc71269c2b9b75542e66f6369eb7fca29934":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"003b59d6ac5be054891ca64ec7dbdc71269c2b9b75542e66f6369eb7fca29934","st":[64,940,3],"unstructured":"unresolved","targets":["method_result:balance_status#/methods/balance_status/returns/properties/state"]},
"group#51da04aef115e03a7cf717a92ddef70b579caa5e5334c780500464c31936606f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"51da04aef115e03a7cf717a92ddef70b579caa5e5334c780500464c31936606f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:create_subvolume#/methods/create_subvolume/args"]},
"group#ef5a3c95feb57cd3ac2338f2199a9f27405c39807431feef152b3b76b94f0a85":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef5a3c95feb57cd3ac2338f2199a9f27405c39807431feef152b3b76b94f0a85","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_subvolume#/methods/create_subvolume/args/additionalProperties"]},
"group#775bfb4c3cbfaa4dd9a01dced692892a2a185f25e40f29fd3c528e6d6fafaba7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"775bfb4c3cbfaa4dd9a01dced692892a2a185f25e40f29fd3c528e6d6fafaba7","st":[22,990,3],"unstructured":"yes","targets":["method_input:create_subvolume#/methods/create_subvolume/args/properties/path"]},
"group#81d9c5180d4c0d19b50d0b29b8075edfe3ab3bd4034819f091d8e96a63487a8b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81d9c5180d4c0d19b50d0b29b8075edfe3ab3bd4034819f091d8e96a63487a8b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create_subvolume#/methods/create_subvolume/returns"]},
"group#97085edff39f638fb44f97209dee6fa8cce380d9043b27dab1004a32a47b9416":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"97085edff39f638fb44f97209dee6fa8cce380d9043b27dab1004a32a47b9416","st":[65,990,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord"]},
"group#335cc3f4ea71b8ff82b1c35b5d18fecae2fa37601873bc24cfe4a26d637b3b2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"335cc3f4ea71b8ff82b1c35b5d18fecae2fa37601873bc24cfe4a26d637b3b2f","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/additionalProperties","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/additionalProperties","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/additionalProperties"]},
"group#ca7b26072ca3915323ac879f3e37e33d13a10f2abc490859b6b1ea0c0e925276":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca7b26072ca3915323ac879f3e37e33d13a10f2abc490859b6b1ea0c0e925276","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/additionalProperties"]},
"group#1c7a2265dcc56b7053cd7b98aaa1c6a52ea6dc7667e861ca9abcccf3a1768a74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1c7a2265dcc56b7053cd7b98aaa1c6a52ea6dc7667e861ca9abcccf3a1768a74","st":[66,360,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/operation"]},
"group#4fcab2fb3f48136908b282bf0b27252831e9c70f9d844ddc0dcb1539ac89cdb7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fcab2fb3f48136908b282bf0b27252831e9c70f9d844ddc0dcb1539ac89cdb7","st":[22,990,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/path"]},
"group#30e1a8e1a950fe053c9eca8ba2622541916dd6b231493c402d2893d38332b692":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"30e1a8e1a950fe053c9eca8ba2622541916dd6b231493c402d2893d38332b692","st":[59,850,3],"unstructured":"unresolved","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/subvolume"]},
"group#a558808db627f7acc0ead27f4707a5d9c564b2d800954081e9f25d8fae8b2749":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a558808db627f7acc0ead27f4707a5d9c564b2d800954081e9f25d8fae8b2749","st":[8,930,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/total_subvolumes"]},
"group#2bfa8e35f9dabe4d5342f087a3a350b8ec2a9760dd3274d92deac66bd4cc976e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2bfa8e35f9dabe4d5342f087a3a350b8ec2a9760dd3274d92deac66bd4cc976e","st":[65,1000,2],"unstructured":"no","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args"]},
"group#d6e7a845aad536a0fb5574b817b4e56eeaee9fc8583ee7e3605c4fb6229a9dfc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6e7a845aad536a0fb5574b817b4e56eeaee9fc8583ee7e3605c4fb6229a9dfc","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args/additionalProperties"]},
"group#c90a82d0229965b9d2d141c47265032ca200e801eb7550cc7998e3921cb29272":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c90a82d0229965b9d2d141c47265032ca200e801eb7550cc7998e3921cb29272","st":[22,970,3],"unstructured":"yes","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args/properties/path"]},
"group#8a71e81376ad26a5d6b56c9388f2564d808ea327564fd790e2c8bea8f5f43f36":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a71e81376ad26a5d6b56c9388f2564d808ea327564fd790e2c8bea8f5f43f36","st":[65,1000,2],"unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns"]},
"group#27f579218828e33b2fd15426ed36fcddea9c0f96454fb78ae4e1c7bc5f627bf2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27f579218828e33b2fd15426ed36fcddea9c0f96454fb78ae4e1c7bc5f627bf2","st":[58,1000,2],"unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/additionalProperties"]},
"group#63b42e8b5fae84a5b42945ee70bf43d8483b597b971fc0e664ac3ce8e00a6004":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63b42e8b5fae84a5b42945ee70bf43d8483b597b971fc0e664ac3ce8e00a6004","st":[22,950,3],"unstructured":"yes","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/path"]},
"group#4e2fba2c8eda1c74c69c61465d77280e954768487810e1011eafc25d55802c20":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e2fba2c8eda1c74c69c61465d77280e954768487810e1011eafc25d55802c20","st":[8,990,3],"unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/remaining_subvolumes"]},
"group#4d07cc1ec0434ac54368068bc6624f0fdc931974e3accafdbe6af592d110de3d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d07cc1ec0434ac54368068bc6624f0fdc931974e3accafdbe6af592d110de3d","st":[57,850,3],"unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/removed_subvolume_id"]},
"group#726cb0d38747460baf0f75aebc43dc61437065700899e99d9bdcd456dce815d2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"726cb0d38747460baf0f75aebc43dc61437065700899e99d9bdcd456dce815d2","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:device_add#/methods/device_add/args"]},
"group#1eb22dd6e94b8c6aef4fee4fd180906c43fa0d4e3e4f284d3365811aa2dc83bd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1eb22dd6e94b8c6aef4fee4fd180906c43fa0d4e3e4f284d3365811aa2dc83bd","st":[58,1000,2],"unstructured":"no","targets":["method_input:device_add#/methods/device_add/args/additionalProperties"]},
"group#534c5c74d37150db6cafe2224f0614684122e80ff6efa97955c1a81af2c55547":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"534c5c74d37150db6cafe2224f0614684122e80ff6efa97955c1a81af2c55547","st":[22,520,3],"unstructured":"yes","targets":["method_input:device_add#/methods/device_add/args/properties/device"]},
"group#4be216c9d97fb092936271e479fe89910d12a46dce8aebc29679e6fed1c17f8e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4be216c9d97fb092936271e479fe89910d12a46dce8aebc29679e6fed1c17f8e","st":[22,970,3],"unstructured":"yes","targets":["method_input:device_add#/methods/device_add/args/properties/path"]},
"group#1b28e915c233539f330ff81fe58058e8a5ebcc26906dd12052131f56e5b38d36":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b28e915c233539f330ff81fe58058e8a5ebcc26906dd12052131f56e5b38d36","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns"]},
"group#e655218a1d38884232393c871d551c7c06edbdce91f20cabcc5bf3b5f9db7613":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e655218a1d38884232393c871d551c7c06edbdce91f20cabcc5bf3b5f9db7613","st":[65,980,3],"unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord"]},
"group#b01357fe2a4abb8dee6706b563b2b9a016baff5e480a7a7f3458e01a2b5f733f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b01357fe2a4abb8dee6706b563b2b9a016baff5e480a7a7f3458e01a2b5f733f","st":[58,1000,2],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/additionalProperties","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/additionalProperties","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/additionalProperties"]},
"group#0572a87d52d450f292ff056802da690ce72ed23b5915988c6e7c67b480da956c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0572a87d52d450f292ff056802da690ce72ed23b5915988c6e7c67b480da956c","st":[58,1000,2],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/additionalProperties"]},
"group#a6ffe1b80ffefe5ccd736399d4fdbc7e2bdf8dd0835a189a87137ba50b55d00a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6ffe1b80ffefe5ccd736399d4fdbc7e2bdf8dd0835a189a87137ba50b55d00a","st":[22,540,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/device"]},
"group#960ac17bdb2718f6332cb67fd41f668413078b09cfe523e2f965388d87663312":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"960ac17bdb2718f6332cb67fd41f668413078b09cfe523e2f965388d87663312","st":[3,990,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/devices"]},
"group#32e299e2b775e05dab93e37443378553f405fd87767b26ec9e95032f94771522":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32e299e2b775e05dab93e37443378553f405fd87767b26ec9e95032f94771522","st":[59,1000,2],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/devices/items"]},
"group#c9aaf35d2203c8fbdd1ef8dccfebec16c795665f8732684aae0f713e8dd4cb1c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9aaf35d2203c8fbdd1ef8dccfebec16c795665f8732684aae0f713e8dd4cb1c","st":[74,720,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/filesystem_uuid"]},
"group#58d74d76460d13b84d133658367946c5bc79b87dbdb2842d62ea3b85e46bf941":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"58d74d76460d13b84d133658367946c5bc79b87dbdb2842d62ea3b85e46bf941","st":[66,280,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/operation"]},
"group#90312f515e6f1eb2aec160e8c82421ae14f7bd7dea3fcbb8b57e325f8e8312d4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"90312f515e6f1eb2aec160e8c82421ae14f7bd7dea3fcbb8b57e325f8e8312d4","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:device_remove#/methods/device_remove/args"]},
"group#8db54388f8bf4ed115d63307155bb4056e2c1bb081763573bcc1ddcd44123413":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8db54388f8bf4ed115d63307155bb4056e2c1bb081763573bcc1ddcd44123413","st":[58,1000,2],"unstructured":"no","targets":["method_input:device_remove#/methods/device_remove/args/additionalProperties"]},
"group#d3078590b086ad1326f89fffe58f4435e5a4d09eb7ec36bab28d8a51e56362fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3078590b086ad1326f89fffe58f4435e5a4d09eb7ec36bab28d8a51e56362fa","st":[22,390,3],"unstructured":"yes","targets":["method_input:device_remove#/methods/device_remove/args/properties/device"]},
"group#1d67029683475911f391392b67611e82a189bc2fc417d089f4e0b18745d11046":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_658120de71f1c9b992d31eec_structured-v3_21","chunk_sha256":"f1145e7316ca65225639bd16970e7b9182df666bc66319273123db8373b68281","source_sha256":"30ab7edd7332d04cb076f9eff1a41e00855b56ca4187f8fa42ab7beab475b368","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/tutorials/cli.md","version_id":"ver_658120de71f1c9b992d31eec"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1d67029683475911f391392b67611e82a189bc2fc417d089f4e0b18745d11046","st":[22,940,3],"unstructured":"yes","targets":["method_input:device_remove#/methods/device_remove/args/properties/path"]},
"group#014e3444eff8ed8b7e8ae3d9d2a6e4b45fb69323cab1d154bd3fc2a58417dabd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"014e3444eff8ed8b7e8ae3d9d2a6e4b45fb69323cab1d154bd3fc2a58417dabd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns"]},
"group#8d4f9f64aacf26e64ca38b3b4b8e8d076d630f7c229759e01793353ebd3b30fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d4f9f64aacf26e64ca38b3b4b8e8d076d630f7c229759e01793353ebd3b30fd","st":[58,1000,2],"unstructured":"no","targets":["method_result:device_remove#/methods/device_remove/returns/additionalProperties"]},
"group#a8a7182f63fa8dbdef80690fafd061f87fa3c7cad862041ae88120c5abfe826e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8a7182f63fa8dbdef80690fafd061f87fa3c7cad862041ae88120c5abfe826e","st":[22,510,3],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/device"]},
"group#6c43c2858b550d9c4cb367b83959ad9afb27cbadb66526f41127cf4f89ce534d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6c43c2858b550d9c4cb367b83959ad9afb27cbadb66526f41127cf4f89ce534d","st":[3,970,3],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/devices"]},
"group#35564e0e35c6ff54fea426664571da73b69550b9bc08e4619abbe52717ae6348":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35564e0e35c6ff54fea426664571da73b69550b9bc08e4619abbe52717ae6348","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:device_remove#/methods/device_remove/returns/properties/devices/items"]},
"group#56ade9987dca02368792512ab15f0e0d5cde39bc31f8e9709fb8eb128ff51391":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56ade9987dca02368792512ab15f0e0d5cde39bc31f8e9709fb8eb128ff51391","st":[74,800,3],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/filesystem_uuid"]},
"group#68c824a1cf691714193d2779fb56b04d12c7ee2f2c66a0b4196d6d8c0d7f5919":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"68c824a1cf691714193d2779fb56b04d12c7ee2f2c66a0b4196d6d8c0d7f5919","st":[4,350,3],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/operation"]},
"group#b91f98708cf933e0e7ee2cb1536cc7067ecb32d33fb93390740d3e5fd99ed258":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b91f98708cf933e0e7ee2cb1536cc7067ecb32d33fb93390740d3e5fd99ed258","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:filesystem_df#/methods/filesystem_df/args"]},
"group#75682b9319f41b089d14ccf831bdc596565245d2ab60ba836aabe5046d041ef2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"75682b9319f41b089d14ccf831bdc596565245d2ab60ba836aabe5046d041ef2","st":[58,1000,2],"unstructured":"no","targets":["method_input:filesystem_df#/methods/filesystem_df/args/additionalProperties"]},
"group#88de13cf35c1128e0f7de4b3043deff9ef870fad20c5b0b71682eba37ac2c3ae":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88de13cf35c1128e0f7de4b3043deff9ef870fad20c5b0b71682eba37ac2c3ae","st":[22,980,3],"unstructured":"yes","targets":["method_input:filesystem_df#/methods/filesystem_df/args/properties/path"]},
"group#02c4b4336e1c9313c564f48e24e64037172f6cfb64cb2bf8a19b04dbd0eb9dcf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"02c4b4336e1c9313c564f48e24e64037172f6cfb64cb2bf8a19b04dbd0eb9dcf","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:filesystem_df#/methods/filesystem_df/returns"]},
"group#693206107a643e3042f6fc997eb179cd16b7630d73635ca116ba4893dd15f72c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"693206107a643e3042f6fc997eb179cd16b7630d73635ca116ba4893dd15f72c","st":[65,980,3],"unstructured":"unresolved","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord"]},
"group#5216aff9a75b4d42ccc46e0744237fad771b4c7791988ab8a9211e26e6d22d64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5216aff9a75b4d42ccc46e0744237fad771b4c7791988ab8a9211e26e6d22d64","st":[58,1000,2],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/additionalProperties","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/additionalProperties"]},
"group#0bcb599ab883e246a8245218ba6bebefe0bd3213ed909e3816509d930a798439":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0bcb599ab883e246a8245218ba6bebefe0bd3213ed909e3816509d930a798439","st":[58,1000,2],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/additionalProperties"]},
"group#50aeb0b43b59763f9175daaa03785d4cc970fa24f02fabbea251aa38a1c62511":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"50aeb0b43b59763f9175daaa03785d4cc970fa24f02fabbea251aa38a1c62511","st":[62,810,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/allocated_bytes"]},
"group#d08cc5df77a80d72bcd49678ac3edac79bdaf8f9e1a341baba77b4187c9bd4f9":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_375","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d08cc5df77a80d72bcd49678ac3edac79bdaf8f9e1a341baba77b4187c9bd4f9","st":[74,760,3],"unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/filesystem_uuid"]},
"group#a7227e4b20577e3b0125752e0f7040cd30d0fa240dbe55dca608a10e4f4777c5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a7227e4b20577e3b0125752e0f7040cd30d0fa240dbe55dca608a10e4f4777c5","st":[3,1000,3],"unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/spaces"]},
"group#0b36d0c105610092c4479eef57cedc5d9d78da719fb117a4e2e2018d5e470148":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b36d0c105610092c4479eef57cedc5d9d78da719fb117a4e2e2018d5e470148","st":[59,1000,2],"unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/spaces/items"]},
"group#91211c6885f11e4c99b68db0d402f69f8ba2851b060300030ffe770a657f97de":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"91211c6885f11e4c99b68db0d402f69f8ba2851b060300030ffe770a657f97de","st":[62,740,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/used_bytes"]},
"group#272997b43d5bf79fd731e6a98a8f069708f21c2541760fa07072b981ac4f8517":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"272997b43d5bf79fd731e6a98a8f069708f21c2541760fa07072b981ac4f8517","st":[65,1000,2],"unstructured":"no","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args"]},
"group#4072df2f0a4297f40999c5502daa04f815f67bf8ec241a76f7ebb7b9f8274fa1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4072df2f0a4297f40999c5502daa04f815f67bf8ec241a76f7ebb7b9f8274fa1","st":[58,1000,2],"unstructured":"no","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args/additionalProperties"]},
"group#5a14cfc4c7b84f9a14f18952d1839ab59b478771ac52ef9bed982197b759800e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a14cfc4c7b84f9a14f18952d1839ab59b478771ac52ef9bed982197b759800e","st":[22,930,3],"unstructured":"yes","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args/properties/path"]},
"group#9a005c40fee3d44fa887c8997793a1fb35e4f777945ba354363e960bebe4d2a9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9a005c40fee3d44fa887c8997793a1fb35e4f777945ba354363e960bebe4d2a9","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns"]},
"group#2eb609c21334ea56a4155e13b9915cab1dded6ec6816e2b01b1e50cfd04ea006":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2eb609c21334ea56a4155e13b9915cab1dded6ec6816e2b01b1e50cfd04ea006","st":[58,1000,2],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/additionalProperties"]},
"group#2fb89193f7051380cc71af8e10554a3ce939ca2142aa872c98a5630a867a95e9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2fb89193f7051380cc71af8e10554a3ce939ca2142aa872c98a5630a867a95e9","st":[62,720,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/allocated_bytes"]},
"group#eb60a7d0ff8a486c4a03fff66d4cef56e504f02a167e5ef0f2b88aaea9a5d4a1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"eb60a7d0ff8a486c4a03fff66d4cef56e504f02a167e5ef0f2b88aaea9a5d4a1","st":[62,820,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/device_total_bytes"]},
"group#443646f14142b7a83a2d71d1fe984fefbc38d1f64deddb34ae6f3c47c4673613":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"443646f14142b7a83a2d71d1fe984fefbc38d1f64deddb34ae6f3c47c4673613","st":[3,1000,3],"unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/devices"]},
"group#f07ce308af4e97d2d0d964770201c38b6cab9da9d91105236274e03a62dfca8e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f07ce308af4e97d2d0d964770201c38b6cab9da9d91105236274e03a62dfca8e","st":[59,1000,2],"unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/devices/items"]},
"group#007de8859cb2c7a43cb09b2f7b7e55ce535551dda7c88a628ee242e88eec3bf6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"007de8859cb2c7a43cb09b2f7b7e55ce535551dda7c88a628ee242e88eec3bf6","st":[74,820,3],"unstructured":"unresolved","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/filesystem_uuid"]},
"group#2727b5d6b25cee84c6d09fb68f15cfff6235588bddcbba8f1f86bf54a9b7328e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2727b5d6b25cee84c6d09fb68f15cfff6235588bddcbba8f1f86bf54a9b7328e","st":[30,750,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/generation"]},
"group#3acb20dc3a466aeea0c1848525ab405472377ed15a81baad25fca6422ba06533":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3acb20dc3a466aeea0c1848525ab405472377ed15a81baad25fca6422ba06533","st":[62,850,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/node_size"]},
"group#ef214fd6e0ffa2923a52594ddb4428514b398232f4e2c688e00806ecc8b7ff82":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef214fd6e0ffa2923a52594ddb4428514b398232f4e2c688e00806ecc8b7ff82","st":[62,920,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/sector_size"]},
"group#7f8e7bfac08289171a8be21d68b0ed6a03aa7156ffbc99e8917b3ea6ee7054d7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f8e7bfac08289171a8be21d68b0ed6a03aa7156ffbc99e8917b3ea6ee7054d7","st":[3,1000,3],"unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/spaces"]},
"group#8604e972917a19e9713c3eed0d01d846495e7467555f1e26bf0d4f96c0431a7f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8604e972917a19e9713c3eed0d01d846495e7467555f1e26bf0d4f96c0431a7f","st":[59,1000,2],"unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/spaces/items"]},
"group#b161288e35a2afd170e5ae1cfbe435955e8f951f57a409fb8a0ff6d15c0dbc91":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b161288e35a2afd170e5ae1cfbe435955e8f951f57a409fb8a0ff6d15c0dbc91","st":[62,720,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/used_bytes"]},
"group#b0cac2a70cefda8e75414d37b87a015f14eb3205f377ead9a3f672edb3179e1a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b0cac2a70cefda8e75414d37b87a015f14eb3205f377ead9a3f672edb3179e1a","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args"]},
"group#429097344cfed62aaa0214a2ff0b2b6725f4edb69d9de5f6628e91aa2d0dc0a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"429097344cfed62aaa0214a2ff0b2b6725f4edb69d9de5f6628e91aa2d0dc0a1","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args/additionalProperties"]},
"group#98163996b0a552aeecd2b3ea96192f124375516678f5bff3af2508125980ce81":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98163996b0a552aeecd2b3ea96192f124375516678f5bff3af2508125980ce81","st":[22,930,3],"unstructured":"yes","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args/properties/path"]},
"group#a418b44d4c156601529ac9b3dfa7b47cf8dd5b94b5db3e34b1bb559c7342bd74":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a418b44d4c156601529ac9b3dfa7b47cf8dd5b94b5db3e34b1bb559c7342bd74","st":[65,1000,2],"unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns"]},
"group#e22c4a45aa9c41a35b07ad28750519b87248b3685f979e6226e031535e246294":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e22c4a45aa9c41a35b07ad28750519b87248b3685f979e6226e031535e246294","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/additionalProperties"]},
"group#dd81ce89ea8c919a4885c98e15da39dc12397f5a39ed53dbc09ef29b05d4e59a":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_31","chunk_sha256":"1cfa57c132582fb7f8300b7a10f7b36f7d0630e288f50ebf70607b0688d04bf5","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"dd81ce89ea8c919a4885c98e15da39dc12397f5a39ed53dbc09ef29b05d4e59a","st":[74,790,3],"unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/filesystem_uuid"]},
"group#cc92b0656aa05b8314b5ca9ec0127c78e7bfb2e154666f09745c15948beffd89":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cc92b0656aa05b8314b5ca9ec0127c78e7bfb2e154666f09745c15948beffd89","st":[3,1000,3],"unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/subvolumes"]},
"group#bcc086f0d76156f0bbb7704b9ecc2cafb86db7b56d89a3f6dee25a19e6ac64dd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcc086f0d76156f0bbb7704b9ecc2cafb86db7b56d89a3f6dee25a19e6ac64dd","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/subvolumes/items"]},
"group#acda0efc6d73028f0f15edc11f6e7deee009eacc2f60688b27c3fdee867be749":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"acda0efc6d73028f0f15edc11f6e7deee009eacc2f60688b27c3fdee867be749","st":[8,880,3],"unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/total"]},
"group#f1c5a7946dfd37b97dd026a7c39bdfae806cefe1a464122a1769dc5fb04fdcb2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f1c5a7946dfd37b97dd026a7c39bdfae806cefe1a464122a1769dc5fb04fdcb2","st":[65,1000,2],"unstructured":"no","targets":["method_input:scrub_start#/methods/scrub_start/args"]},
"group#349602c58ab4fad1fe19a8cb66e0526471d05953c4a74034e590130550a777b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"349602c58ab4fad1fe19a8cb66e0526471d05953c4a74034e590130550a777b6","st":[58,1000,2],"unstructured":"no","targets":["method_input:scrub_start#/methods/scrub_start/args/additionalProperties"]},
"group#a2e54d5f5e288a812cc6c3aae98a099140fced28ce8fa508ec70d4d25b0bc8f3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2e54d5f5e288a812cc6c3aae98a099140fced28ce8fa508ec70d4d25b0bc8f3","st":[22,950,3],"unstructured":"yes","targets":["method_input:scrub_start#/methods/scrub_start/args/properties/path"]},
"group#917b508c9f7aa5bda4554592ce8ef22881305c9ab07dcd22b27e83d28786b77e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"917b508c9f7aa5bda4554592ce8ef22881305c9ab07dcd22b27e83d28786b77e","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns"]},
"group#a59eaffd83d22ad08c68c3aeefe9b639e8de4b13fd4cdcced4898ec7f52644ad":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a59eaffd83d22ad08c68c3aeefe9b639e8de4b13fd4cdcced4898ec7f52644ad","st":[65,940,3],"unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord"]},
"group#ce8e31d63a3937f8c1e7ed9060aecefa3353d02736948fe8dee6f6f0890c683f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ce8e31d63a3937f8c1e7ed9060aecefa3353d02736948fe8dee6f6f0890c683f","st":[58,1000,2],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/additionalProperties","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/additionalProperties"]},
"group#ea0e7058e003233a23f4fdf01f2649dbe32547d81f50b8ab538eabc1c7079835":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea0e7058e003233a23f4fdf01f2649dbe32547d81f50b8ab538eabc1c7079835","st":[64,720,3],"unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubState","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubState"]},
"group#6f04af5dd494aba35ae04dc7b2a47597c80ef32663cf927a1e495601bb379d45":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6f04af5dd494aba35ae04dc7b2a47597c80ef32663cf927a1e495601bb379d45","st":[58,1000,2],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/additionalProperties"]},
"group#c24bc9d39c266d579ddb1924271ec32133a2ae4d62e41145eb6d4adb67463d0f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c24bc9d39c266d579ddb1924271ec32133a2ae4d62e41145eb6d4adb67463d0f","st":[3,990,3],"unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/devices"]},
"group#dec870676cabc379e6590a67116ecc6b91e473ea4752c60b75958cecf8b88275":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dec870676cabc379e6590a67116ecc6b91e473ea4752c60b75958cecf8b88275","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/devices/items"]},
"group#f33d16ee7645a06f28b1011b9bc3f630a7cef95d507a3892ea6831b4fe0b1f58":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f33d16ee7645a06f28b1011b9bc3f630a7cef95d507a3892ea6831b4fe0b1f58","st":[74,760,3],"unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/filesystem_uuid"]},
"group#5a87e5060325279149a489eed1eb8170c109e196076cb4ca27372c80964854da":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5a87e5060325279149a489eed1eb8170c109e196076cb4ca27372c80964854da","st":[64,750,3],"unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/state"]},
"group#07e47d5077956872dc14372e03e68d27e7f9460852f6057b4d2a488209709b15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"07e47d5077956872dc14372e03e68d27e7f9460852f6057b4d2a488209709b15","st":[65,1000,2],"unstructured":"no","targets":["method_input:scrub_status#/methods/scrub_status/args"]},
"group#503d130bda89148db537f3c6c2b4f51266df44f41f0014f95ad968b6275039c8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"503d130bda89148db537f3c6c2b4f51266df44f41f0014f95ad968b6275039c8","st":[58,1000,2],"unstructured":"no","targets":["method_input:scrub_status#/methods/scrub_status/args/additionalProperties"]},
"group#7c1360e9109febf1c1c7ad06b9ebb5f59270926780bb740572c16dbdbeeb6d2d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c1360e9109febf1c1c7ad06b9ebb5f59270926780bb740572c16dbdbeeb6d2d","st":[22,970,3],"unstructured":"yes","targets":["method_input:scrub_status#/methods/scrub_status/args/properties/path"]},
"group#ae3be0eb2c98f16e5531c198622fa78f3e3fcf792c1b1a45782d1cbf683ffd17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ae3be0eb2c98f16e5531c198622fa78f3e3fcf792c1b1a45782d1cbf683ffd17","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:scrub_status#/methods/scrub_status/returns"]},
"group#f068f5605fad990d706774fe0d59e90e6bfcabdb5c7f66f6ec1d4cdd1b26440c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f068f5605fad990d706774fe0d59e90e6bfcabdb5c7f66f6ec1d4cdd1b26440c","st":[58,1000,2],"unstructured":"no","targets":["method_result:scrub_status#/methods/scrub_status/returns/additionalProperties"]},
"group#981244c65edbc575673597d9eb88ec3e762ea9e66f9303f7d5ab4e4506078847":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"981244c65edbc575673597d9eb88ec3e762ea9e66f9303f7d5ab4e4506078847","st":[3,1000,3],"unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/devices"]},
"group#89d482561e69ddad4d6ad288d90f8337f1d7f03ded0fffe5ff692f9d36babc4a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"89d482561e69ddad4d6ad288d90f8337f1d7f03ded0fffe5ff692f9d36babc4a","st":[59,1000,2],"unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/devices/items"]},
"group#028d2d425aa985b7a46964bc210e2b271340f2f089a52eaa5bd4a2985c913cec":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"028d2d425aa985b7a46964bc210e2b271340f2f089a52eaa5bd4a2985c913cec","st":[74,770,3],"unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/filesystem_uuid"]},
"group#34a74cdf8a6ef099f325b7ddb5af6f94d7db95d78edaeea5927973c23207eb27":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"34a74cdf8a6ef099f325b7ddb5af6f94d7db95d78edaeea5927973c23207eb27","st":[59,510,3],"unstructured":"no","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/state"]},
"group#cf1dffe75100fbab4d079828df0cb0ce28e4e9e0a33790ec47bf590794c2aa16":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cf1dffe75100fbab4d079828df0cb0ce28e4e9e0a33790ec47bf590794c2aa16","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:snapshot#/methods/snapshot/args"]},
"group#fbbe1c40b59e6997c851daac90c71ba49e6758486c825ab886cdb82921540e03":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fbbe1c40b59e6997c851daac90c71ba49e6758486c825ab886cdb82921540e03","st":[58,1000,2],"unstructured":"no","targets":["method_input:snapshot#/methods/snapshot/args/additionalProperties"]},
"group#5c181b8d97700ad65bee9789cc7c1b8b2e68e918935f7b46f3ae3881999559c5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c181b8d97700ad65bee9789cc7c1b8b2e68e918935f7b46f3ae3881999559c5","st":[22,870,3],"unstructured":"yes","targets":["method_input:snapshot#/methods/snapshot/args/properties/destination"]},
"group#1c4e86bd62b2a402b381bae7848a69ee0836a3bb4c41e570aa251b56563059ea":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c4e86bd62b2a402b381bae7848a69ee0836a3bb4c41e570aa251b56563059ea","st":[1,1000,3],"unstructured":"no","targets":["method_input:snapshot#/methods/snapshot/args/properties/readonly"]},
"group#bf9400088a74bc7871410e9ffe57ea9d3589d896572dade4c0aa10e2a1800e9a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf9400088a74bc7871410e9ffe57ea9d3589d896572dade4c0aa10e2a1800e9a","st":[22,840,3],"unstructured":"yes","targets":["method_input:snapshot#/methods/snapshot/args/properties/source"]},
"group#c61b5543ce08992b4f59a18d6114b28e0c84fe4eace078160de023c032a52cf4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c61b5543ce08992b4f59a18d6114b28e0c84fe4eace078160de023c032a52cf4","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:snapshot#/methods/snapshot/returns"]},
"group#b18f2999aad634b5e076613fd31862b3e65a2e52cb2cd3fb5f4f4a1be14e71ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b18f2999aad634b5e076613fd31862b3e65a2e52cb2cd3fb5f4f4a1be14e71ea","st":[58,1000,2],"unstructured":"no","targets":["method_result:snapshot#/methods/snapshot/returns/additionalProperties"]},
"group#839f57514508c785c19499bb6cb7ac5bc5934c70490d19121c9c05c843f3945b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"839f57514508c785c19499bb6cb7ac5bc5934c70490d19121c9c05c843f3945b","st":[66,360,3],"unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/operation"]},
"group#287c6086415ba1eb64ac78f19931438bf8444aed00dd5453f0f0747386c3c259":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,980],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"287c6086415ba1eb64ac78f19931438bf8444aed00dd5453f0f0747386c3c259","st":[22,960,3],"unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/path"]},
"group#12ec409437d865c5769c1643fcca08f3359cbc75ff811346686b385f2ffd7144":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12ec409437d865c5769c1643fcca08f3359cbc75ff811346686b385f2ffd7144","st":[65,560,3],"unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/subvolume"]},
"group#12aa76088b35252475d7c2420838f2f64ee312be4115807ed79a351ac6e71206":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"12aa76088b35252475d7c2420838f2f64ee312be4115807ed79a351ac6e71206","st":[8,980,3],"unstructured":"no","targets":["method_result:snapshot#/methods/snapshot/returns/properties/total_subvolumes"]}
}"####,
    }
}
// End source-owned Jev field context.
