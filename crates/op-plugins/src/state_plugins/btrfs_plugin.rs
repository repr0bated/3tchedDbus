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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f08acd77fe26cb1e157cf2bd9ff2f38166ff7b4f759dfc97baf652dc0c897213","st":[57,900,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34bfa9a21ff7b3a0aff163f00d461a0c683c5a8cc8ba00db47fbb93c10c62f05","st":[66,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2419db3b9cb44b67d60ce6bacfe9cbc1fe07f760a34909018663952fb77175d","st":[57,850,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub parent_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b20e443a2b190491b7d49a28d69be65860a7a93b4629a378b26e01c6006347a","st":[30,550,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub generation: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_221","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d5fbac2d2ea0d87a2a1841dc8a8d1f90248262e4eae99ee99a39e9886f510c3d","st":[74,960,1],"unstructured":"yes","semantic_type_hint":"uuid"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_6","chunk_sha256":"e267eca32b11ed9a03ee2e15e129946235e5c5ac6e5c54ecfd9525eb742d42ab","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ebcf9fef6443cbff966f4f1a708b36a54c875f2e62082a2726445a93344e7de2","st":[74,860,3],"unstructured":"yes","semantic_type_hint":"uuid"} */ pub parent_uuid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"68786409ba6c34f6ab5c2eb293ececed45e71b215dd1a12607ccb1aae62d138a","st":[74,890,3],"unstructured":"yes","semantic_type_hint":"uuid"} */ pub received_uuid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ed8ee253679f08ca6bde9ac9f892c4364d1e2c51990b7dddd7ec6a100b08aee","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub readonly: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"590e00d0673a1977abcd0895349f9200fbf4fc09adcfc3acd4651a8e9fb85d5d","st":[8,980,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Null means no application-level count cap; filesystem/resource constraints still apply.
    pub maximum_supported: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScrubProgressRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7194184ec1b770f54c10863b7c9bd2b09f8f8a13c2a42e80b073d7186d9174f","st":[57,730,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub device_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6ce30b816e9846aa4249eda4c9c392958a91b2c742e45bf488f32ee92683c25b","st":[62,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub data_bytes_scrubbed: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"32de70759ee38bb179953d6d902298c32f638f9b6f415357e2e2512a9d7f1467","st":[62,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub tree_bytes_scrubbed: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ee32dc671c093bad65b0920800c88052cfd2e612deb4d5b7ab3938684bd60ea2","st":[8,590,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub read_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b81f0bba176e31c8844df97d437ba3a93030040cf2958b53a8c2580c0b4a1693","st":[8,710,3],"unstructured":"no","semantic_type_hint":"count"} */ pub checksum_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d2925cb733829754d7c8cb85d7798bdbbe75fa358bbe800244726ebf6d9e0fe7","st":[8,570,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub verify_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0562c2f855c36f40135cfeb81d5dbedc4c2cba7b8a49694218ffc63ad264ed5d","st":[8,750,3],"unstructured":"no","semantic_type_hint":"count"} */ pub uncorrectable_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"be4b887ce05ad6af4d00ff9cabb3de4412433afd033ad26f2e6656e8817a344e","st":[8,660,3],"unstructured":"no","semantic_type_hint":"count"} */ pub corrected_errors: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"391d43ea7b1a891d9ada0e0879131b942ac45dfc4495fe746fa41a1232d8fb4a","st":[8,760,3],"unstructured":"no","semantic_type_hint":"count"} */ pub expected_chunks: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7e7a0ff4512ffb0e48b7ac396230ebcaf20c434f08b5cbe9e473bb06402711fd","st":[8,740,3],"unstructured":"no","semantic_type_hint":"count"} */ pub considered_chunks: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"30d2952ae7a4c731bb5cc859a3f3ae7257d528b3aee1cd793daddce2e4ab32e1","st":[8,810,3],"unstructured":"no","semantic_type_hint":"count"} */ pub completed_chunks: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a60253210f43868e5a9772add781b39d3a43d775c09067fede9806bff2c53a3","st":[30,910,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub flags: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2b0a9447aa76525707b5739ac65bc166ced0256fb3f2f0e8cea49269d11f96ee","st":[62,780,3],"unstructured":"no","semantic_type_hint":"size"} */ pub total_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"590af881d42308914c667103743b8842ef6cb223c9b41ec94430f4fd153f47c0","st":[62,780,3],"unstructured":"no","semantic_type_hint":"size"} */ pub used_bytes: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ebb47425046a2e1bd228969c4c4f90fd30d5850b09b2a57c18dd80fd396b8f50","st":[57,960,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub id: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_138","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"7767e97f2350645836088d42f26783e422321fc426c433a35a24dad677c0a878","st":[74,960,1],"unstructured":"unresolved","semantic_type_hint":"uuid"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3402b9441e97c6438807e93fb80b67c407771d572a4d6bbed2bb3739abd5c48b","st":[22,850,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8563c3e20ba1e034c7efc1d8ba021058eb33562294acbf8ad60c422446fcef45","st":[62,820,3],"unstructured":"no","semantic_type_hint":"size"} */ pub total_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"36dd2bf4ce0c8bdc52d8a7d6fb3d756ef173a36fed43b9c5bc5f0f32ec8d87bf","st":[62,720,3],"unstructured":"no","semantic_type_hint":"size"} */ pub bytes_used: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"06d93a2d65ba66d4bb13f22267ef42358943d4efd070a323d8214f43c4826256","st":[8,950,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Null means no application-level count cap; filesystem/resource constraints still apply.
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
"group#f08acd77fe26cb1e157cf2bd9ff2f38166ff7b4f759dfc97baf652dc0c897213":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f08acd77fe26cb1e157cf2bd9ff2f38166ff7b4f759dfc97baf652dc0c897213","st":[57,900,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/id","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/id","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/id"]},
"group#34bfa9a21ff7b3a0aff163f00d461a0c683c5a8cc8ba00db47fbb93c10c62f05":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34bfa9a21ff7b3a0aff163f00d461a0c683c5a8cc8ba00db47fbb93c10c62f05","st":[66,490,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/name","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/name","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/name"]},
"group#e2419db3b9cb44b67d60ce6bacfe9cbc1fe07f760a34909018663952fb77175d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2419db3b9cb44b67d60ce6bacfe9cbc1fe07f760a34909018663952fb77175d","st":[57,850,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/parent_id","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/parent_id","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/parent_id"]},
"group#0b20e443a2b190491b7d49a28d69be65860a7a93b4629a378b26e01c6006347a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b20e443a2b190491b7d49a28d69be65860a7a93b4629a378b26e01c6006347a","st":[30,550,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/generation","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/generation","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/generation"]},
"group#d5fbac2d2ea0d87a2a1841dc8a8d1f90248262e4eae99ee99a39e9886f510c3d":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_221","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d5fbac2d2ea0d87a2a1841dc8a8d1f90248262e4eae99ee99a39e9886f510c3d","st":[74,960,1],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/uuid"]},
"group#ebcf9fef6443cbff966f4f1a708b36a54c875f2e62082a2726445a93344e7de2":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_6","chunk_sha256":"e267eca32b11ed9a03ee2e15e129946235e5c5ac6e5c54ecfd9525eb742d42ab","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ebcf9fef6443cbff966f4f1a708b36a54c875f2e62082a2726445a93344e7de2","st":[74,860,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/parent_uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/parent_uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/parent_uuid"]},
"group#68786409ba6c34f6ab5c2eb293ececed45e71b215dd1a12607ccb1aae62d138a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"68786409ba6c34f6ab5c2eb293ececed45e71b215dd1a12607ccb1aae62d138a","st":[74,890,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/received_uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/received_uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/received_uuid"]},
"group#4ed8ee253679f08ca6bde9ac9f892c4364d1e2c51990b7dddd7ec6a100b08aee":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ed8ee253679f08ca6bde9ac9f892c4364d1e2c51990b7dddd7ec6a100b08aee","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/readonly","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/readonly","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/readonly"]},
"group#590e00d0673a1977abcd0895349f9200fbf4fc09adcfc3acd4651a8e9fb85d5d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"590e00d0673a1977abcd0895349f9200fbf4fc09adcfc3acd4651a8e9fb85d5d","st":[8,980,3],"unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/maximum_supported"]},
"group#b7194184ec1b770f54c10863b7c9bd2b09f8f8a13c2a42e80b073d7186d9174f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7194184ec1b770f54c10863b7c9bd2b09f8f8a13c2a42e80b073d7186d9174f","st":[57,730,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/device_id","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/device_id"]},
"group#6ce30b816e9846aa4249eda4c9c392958a91b2c742e45bf488f32ee92683c25b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6ce30b816e9846aa4249eda4c9c392958a91b2c742e45bf488f32ee92683c25b","st":[62,600,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/data_bytes_scrubbed","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/data_bytes_scrubbed"]},
"group#32de70759ee38bb179953d6d902298c32f638f9b6f415357e2e2512a9d7f1467":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"32de70759ee38bb179953d6d902298c32f638f9b6f415357e2e2512a9d7f1467","st":[62,600,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/tree_bytes_scrubbed","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/tree_bytes_scrubbed"]},
"group#ee32dc671c093bad65b0920800c88052cfd2e612deb4d5b7ab3938684bd60ea2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ee32dc671c093bad65b0920800c88052cfd2e612deb4d5b7ab3938684bd60ea2","st":[8,590,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/read_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/read_errors"]},
"group#b81f0bba176e31c8844df97d437ba3a93030040cf2958b53a8c2580c0b4a1693":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b81f0bba176e31c8844df97d437ba3a93030040cf2958b53a8c2580c0b4a1693","st":[8,710,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/checksum_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/checksum_errors"]},
"group#d2925cb733829754d7c8cb85d7798bdbbe75fa358bbe800244726ebf6d9e0fe7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d2925cb733829754d7c8cb85d7798bdbbe75fa358bbe800244726ebf6d9e0fe7","st":[8,570,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/verify_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/verify_errors"]},
"group#0562c2f855c36f40135cfeb81d5dbedc4c2cba7b8a49694218ffc63ad264ed5d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0562c2f855c36f40135cfeb81d5dbedc4c2cba7b8a49694218ffc63ad264ed5d","st":[8,750,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/uncorrectable_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/uncorrectable_errors"]},
"group#be4b887ce05ad6af4d00ff9cabb3de4412433afd033ad26f2e6656e8817a344e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"be4b887ce05ad6af4d00ff9cabb3de4412433afd033ad26f2e6656e8817a344e","st":[8,660,3],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/corrected_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/corrected_errors"]},
"group#391d43ea7b1a891d9ada0e0879131b942ac45dfc4495fe746fa41a1232d8fb4a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"391d43ea7b1a891d9ada0e0879131b942ac45dfc4495fe746fa41a1232d8fb4a","st":[8,760,3],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/expected_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/expected_chunks"]},
"group#7e7a0ff4512ffb0e48b7ac396230ebcaf20c434f08b5cbe9e473bb06402711fd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7e7a0ff4512ffb0e48b7ac396230ebcaf20c434f08b5cbe9e473bb06402711fd","st":[8,740,3],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/considered_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/considered_chunks"]},
"group#30d2952ae7a4c731bb5cc859a3f3ae7257d528b3aee1cd793daddce2e4ab32e1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"30d2952ae7a4c731bb5cc859a3f3ae7257d528b3aee1cd793daddce2e4ab32e1","st":[8,810,3],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/completed_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/completed_chunks"]},
"group#4a60253210f43868e5a9772add781b39d3a43d775c09067fede9806bff2c53a3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a60253210f43868e5a9772add781b39d3a43d775c09067fede9806bff2c53a3","st":[30,910,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/flags","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/flags"]},
"group#2b0a9447aa76525707b5739ac65bc166ced0256fb3f2f0e8cea49269d11f96ee":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2b0a9447aa76525707b5739ac65bc166ced0256fb3f2f0e8cea49269d11f96ee","st":[62,780,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/total_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/total_bytes"]},
"group#590af881d42308914c667103743b8842ef6cb223c9b41ec94430f4fd153f47c0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"590af881d42308914c667103743b8842ef6cb223c9b41ec94430f4fd153f47c0","st":[62,780,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/used_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/used_bytes"]},
"group#ebb47425046a2e1bd228969c4c4f90fd30d5850b09b2a57c18dd80fd396b8f50":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ebb47425046a2e1bd228969c4c4f90fd30d5850b09b2a57c18dd80fd396b8f50","st":[57,960,3],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/id","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/id","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/id"]},
"group#7767e97f2350645836088d42f26783e422321fc426c433a35a24dad677c0a878":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_138","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"7767e97f2350645836088d42f26783e422321fc426c433a35a24dad677c0a878","st":[74,960,1],"unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/uuid","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/uuid","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/uuid"]},
"group#3402b9441e97c6438807e93fb80b67c407771d572a4d6bbed2bb3739abd5c48b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3402b9441e97c6438807e93fb80b67c407771d572a4d6bbed2bb3739abd5c48b","st":[22,850,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/path","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/path","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/path"]},
"group#8563c3e20ba1e034c7efc1d8ba021058eb33562294acbf8ad60c422446fcef45":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8563c3e20ba1e034c7efc1d8ba021058eb33562294acbf8ad60c422446fcef45","st":[62,820,3],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/total_bytes","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/total_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/total_bytes"]},
"group#36dd2bf4ce0c8bdc52d8a7d6fb3d756ef173a36fed43b9c5bc5f0f32ec8d87bf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"36dd2bf4ce0c8bdc52d8a7d6fb3d756ef173a36fed43b9c5bc5f0f32ec8d87bf","st":[62,720,3],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/bytes_used","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/bytes_used","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/bytes_used"]},
"group#06d93a2d65ba66d4bb13f22267ef42358943d4efd070a323d8214f43c4826256":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"06d93a2d65ba66d4bb13f22267ef42358943d4efd070a323d8214f43c4826256","st":[8,950,3],"unstructured":"no","targets":["state#/fields/maximum_subvolumes"]},
"group#63b95a97ec9876a3d76cedf916dc049fb27abe4a1c98f856f6c4489f488b4075":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63b95a97ec9876a3d76cedf916dc049fb27abe4a1c98f856f6c4489f488b4075","st":[70,420,3],"unstructured":"yes","targets":["state#/fields/deployment_transport"]},
"group#5ce5c373b42afe0399de5442e333137f73b52caa3bb180d260f172fb50408b07":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5ce5c373b42afe0399de5442e333137f73b52caa3bb180d260f172fb50408b07","st":[65,1000,2],"unstructured":"yes","targets":["method_input:balance_start#/methods/balance_start/args"]},
"group#9782e1d80ff952961d8c78977f4cc45f697d89af42f946414da037a63e85956b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9782e1d80ff952961d8c78977f4cc45f697d89af42f946414da037a63e85956b","st":[58,1000,2],"unstructured":"no","targets":["method_input:balance_start#/methods/balance_start/args/additionalProperties"]},
"group#853a4b41a585bb5806249a89c44b4eaed43ae9a91468adacda78f7223a54231d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"853a4b41a585bb5806249a89c44b4eaed43ae9a91468adacda78f7223a54231d","st":[22,990,3],"unstructured":"yes","targets":["method_input:balance_start#/methods/balance_start/args/properties/path"]},
"group#4685211cd35b623d06f9106dbe6e6450a6ccfc6f6520c8a61a3ba88682fa7ad8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4685211cd35b623d06f9106dbe6e6450a6ccfc6f6520c8a61a3ba88682fa7ad8","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns"]},
"group#f8063cce2f08d578091bb53f548c46e082741a39ad11b2d6b24705e45e919030":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f8063cce2f08d578091bb53f548c46e082741a39ad11b2d6b24705e45e919030","st":[65,960,3],"unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord"]},
"group#9a153dca552847cc75aebcb0e4943ada651ea09349be024b004d3860b36dae28":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a153dca552847cc75aebcb0e4943ada651ea09349be024b004d3860b36dae28","st":[58,1000,2],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/additionalProperties","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/additionalProperties"]},
"group#2b8c7b2379b1bb28266853b37317b86b8cfbda9b0adb5d4feda08120a21190de":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2b8c7b2379b1bb28266853b37317b86b8cfbda9b0adb5d4feda08120a21190de","st":[64,980,3],"unstructured":"yes","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceState","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceState"]},
"group#e0ab6ad114718f6e7a45e0d8eac3825909f692f1cf55f2e2f1ebe5322b4570de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e0ab6ad114718f6e7a45e0d8eac3825909f692f1cf55f2e2f1ebe5322b4570de","st":[58,1000,2],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/additionalProperties"]},
"group#838817d873bf302a8defaacdb4b88141f3b7b21afa11e4b3b0201f60cd82581a":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_31","chunk_sha256":"1cfa57c132582fb7f8300b7a10f7b36f7d0630e288f50ebf70607b0688d04bf5","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"838817d873bf302a8defaacdb4b88141f3b7b21afa11e4b3b0201f60cd82581a","st":[74,600,3],"unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/properties/filesystem_uuid"]},
"group#da16836d57c76c5437e45f35f288dedb28e0f87400884d2eb5a4e0825a5e3688":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da16836d57c76c5437e45f35f288dedb28e0f87400884d2eb5a4e0825a5e3688","st":[65,560,3],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress"]},
"group#8eccc13681d91f608af5026bd5f642fb015b156728cdb3292342102051c98a0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eccc13681d91f608af5026bd5f642fb015b156728cdb3292342102051c98a0e","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress/anyOf/0"]},
"group#ef40cd8688a7af418be17dd5d8eec97d1e4f0cdd691550f8f62ee54c6fb354af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef40cd8688a7af418be17dd5d8eec97d1e4f0cdd691550f8f62ee54c6fb354af","st":[40,1000,2],"unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress/anyOf/1"]},
"group#f57ae1869272995e87e0734b62b98ba147c5e0e63d9477e31099502c32a827c7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f57ae1869272995e87e0734b62b98ba147c5e0e63d9477e31099502c32a827c7","st":[64,900,3],"unstructured":"yes","targets":["method_result:balance_start#/methods/balance_start/returns/properties/state"]},
"group#6bcf66a717b4370dcb25193be5f7b80a8a02b1cb4f7d375426fb7ef8e7d8d443":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6bcf66a717b4370dcb25193be5f7b80a8a02b1cb4f7d375426fb7ef8e7d8d443","st":[65,1000,2],"unstructured":"no","targets":["method_input:balance_status#/methods/balance_status/args"]},
"group#b1d593086c9b28e569bddcb3bb9ef30a65542c0aefedc439105d4569677a4d40":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1d593086c9b28e569bddcb3bb9ef30a65542c0aefedc439105d4569677a4d40","st":[58,1000,2],"unstructured":"no","targets":["method_input:balance_status#/methods/balance_status/args/additionalProperties"]},
"group#d344e12e8bead4a5b1b4d016fc72870d473f68179e509330eadf7acc6fb1f1fc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d344e12e8bead4a5b1b4d016fc72870d473f68179e509330eadf7acc6fb1f1fc","st":[22,990,3],"unstructured":"yes","targets":["method_input:balance_status#/methods/balance_status/args/properties/path"]},
"group#18ccabb762f75339ea197287c231334efdf9e3b1c1b0e8a7a4cfaf85f7485d3d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"18ccabb762f75339ea197287c231334efdf9e3b1c1b0e8a7a4cfaf85f7485d3d","st":[65,1000,2],"unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns"]},
"group#2c551d4a215b4f501019a5969f0ba09c0015d9fa542716f4f1bc5a85e847b320":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c551d4a215b4f501019a5969f0ba09c0015d9fa542716f4f1bc5a85e847b320","st":[58,1000,2],"unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/additionalProperties"]},
"group#ab92cc927dbed81bbd8416ca276879ba76a4978495c2582da6e90ccc9d609ca6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ab92cc927dbed81bbd8416ca276879ba76a4978495c2582da6e90ccc9d609ca6","st":[74,590,3],"unstructured":"yes","targets":["method_result:balance_status#/methods/balance_status/returns/properties/filesystem_uuid"]},
"group#51d3e180222e4700e19d15b2275d97199334f16627da3a6ed61610cbdf9a8c2b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51d3e180222e4700e19d15b2275d97199334f16627da3a6ed61610cbdf9a8c2b","st":[65,820,3],"unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress"]},
"group#c3feb79102fe1216d80a80cc1beb86fcb4afb8e65b07dc23a8a84c9a21ac5a84":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3feb79102fe1216d80a80cc1beb86fcb4afb8e65b07dc23a8a84c9a21ac5a84","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress/anyOf/0"]},
"group#27c8cd0f7363c9690b89b080d65963ee44781318d8f8196e51f5030237e20525":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27c8cd0f7363c9690b89b080d65963ee44781318d8f8196e51f5030237e20525","st":[40,1000,2],"unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress/anyOf/1"]},
"group#3c0d06c90ffcf263957866c00fef4d1063eb095a6577a84d18a19e3500de035b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3c0d06c90ffcf263957866c00fef4d1063eb095a6577a84d18a19e3500de035b","st":[64,940,3],"unstructured":"unresolved","targets":["method_result:balance_status#/methods/balance_status/returns/properties/state"]},
"group#8bd199e3694b44ea38cac356b0541527a7073c1d5d50fabd4eee10b4ea09a2b9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8bd199e3694b44ea38cac356b0541527a7073c1d5d50fabd4eee10b4ea09a2b9","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:create_subvolume#/methods/create_subvolume/args"]},
"group#0731f9badcccbc5c685346eec5586b412f5a0dedc6afe0313281c1006be81e4e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0731f9badcccbc5c685346eec5586b412f5a0dedc6afe0313281c1006be81e4e","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_subvolume#/methods/create_subvolume/args/additionalProperties"]},
"group#4e0c2954a622e0a75934e7e9c76a336def6de554377a75d79caf683e6430364c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e0c2954a622e0a75934e7e9c76a336def6de554377a75d79caf683e6430364c","st":[22,990,3],"unstructured":"yes","targets":["method_input:create_subvolume#/methods/create_subvolume/args/properties/path"]},
"group#cecbe1156279b0a019b4afba3a4a047b4e2d5357a3204c41f45e834373399e29":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cecbe1156279b0a019b4afba3a4a047b4e2d5357a3204c41f45e834373399e29","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create_subvolume#/methods/create_subvolume/returns"]},
"group#1703006264dd9c2f95b86ad54b2c55f9a3cf23316418f4a28bacb8e9628f694a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1703006264dd9c2f95b86ad54b2c55f9a3cf23316418f4a28bacb8e9628f694a","st":[65,990,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord"]},
"group#3277d895e86800a0238bdcdcd0cafa8c5e00b549d1fc24e697409f10b264fae9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3277d895e86800a0238bdcdcd0cafa8c5e00b549d1fc24e697409f10b264fae9","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/additionalProperties","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/additionalProperties","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/additionalProperties"]},
"group#e477518890ed346323cca1806d55dbd513504c10a48f1c28222475ce307abbe8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e477518890ed346323cca1806d55dbd513504c10a48f1c28222475ce307abbe8","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/additionalProperties"]},
"group#041c78b937e5cf464d153bb36039ca7dc8cf1881d15bef434a9c612c813f8543":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"041c78b937e5cf464d153bb36039ca7dc8cf1881d15bef434a9c612c813f8543","st":[66,360,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/operation"]},
"group#d1a643ffa6662f6494ca444e7cd18a3549bf7cd3983b3006508b52c64866a788":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1a643ffa6662f6494ca444e7cd18a3549bf7cd3983b3006508b52c64866a788","st":[22,990,3],"unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/path"]},
"group#59b9ed71c7e538298e6345c05e8d368d74a241de4430992a152fc862ce8ce45a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"59b9ed71c7e538298e6345c05e8d368d74a241de4430992a152fc862ce8ce45a","st":[59,850,3],"unstructured":"unresolved","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/subvolume"]},
"group#aa47298d2d66c7d859f349b75f80423ab36e031b963a91b60ba61a51c38f3cf4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"aa47298d2d66c7d859f349b75f80423ab36e031b963a91b60ba61a51c38f3cf4","st":[8,930,3],"unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/total_subvolumes"]},
"group#21d72fff629b372ac73245ab0932a419b106932cbc127fced9fe48b452684ba0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"21d72fff629b372ac73245ab0932a419b106932cbc127fced9fe48b452684ba0","st":[65,1000,2],"unstructured":"no","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args"]},
"group#cb72e7750994291e039f5abdf32dc096ec29abf9035268a976fc6c230517d3aa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb72e7750994291e039f5abdf32dc096ec29abf9035268a976fc6c230517d3aa","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args/additionalProperties"]},
"group#f52debb003fe4005dda2cbc89ecfce2fefba9a9fe414f2ae9b2dccb8e98c0a65":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f52debb003fe4005dda2cbc89ecfce2fefba9a9fe414f2ae9b2dccb8e98c0a65","st":[22,970,3],"unstructured":"yes","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args/properties/path"]},
"group#b873632ebe1ba20d3afeefa610686228c772b95bc45ac54b17de601987359b0c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b873632ebe1ba20d3afeefa610686228c772b95bc45ac54b17de601987359b0c","st":[65,1000,2],"unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns"]},
"group#690420bc5caccb3fbcbf46497bb3dcc24dbd180e36bdb0ce7026ab0fbb96a212":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"690420bc5caccb3fbcbf46497bb3dcc24dbd180e36bdb0ce7026ab0fbb96a212","st":[58,1000,2],"unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/additionalProperties"]},
"group#458e77e4122b5e2864f9919566bec858896e31969a5418d8d47f152d7c92432e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"458e77e4122b5e2864f9919566bec858896e31969a5418d8d47f152d7c92432e","st":[22,950,3],"unstructured":"yes","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/path"]},
"group#b4da58a17481a5e5091cb609e26d66acd2373ec36ffad2736f1fb53fcdaaf863":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4da58a17481a5e5091cb609e26d66acd2373ec36ffad2736f1fb53fcdaaf863","st":[8,990,3],"unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/remaining_subvolumes"]},
"group#2520adfeeac26409817f3cf35083c9ea0b015474f159c7cce93c64ae2315dacf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2520adfeeac26409817f3cf35083c9ea0b015474f159c7cce93c64ae2315dacf","st":[57,850,3],"unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/removed_subvolume_id"]},
"group#3f996287fc6755cc281dfabdb7be35bacb63fca895797a5a12daf9f38d55ea1d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3f996287fc6755cc281dfabdb7be35bacb63fca895797a5a12daf9f38d55ea1d","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:device_add#/methods/device_add/args"]},
"group#a3a153d4969953243e822e5114efeca02978e76abc3c8f21397cf4d1b8047040":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3a153d4969953243e822e5114efeca02978e76abc3c8f21397cf4d1b8047040","st":[58,1000,2],"unstructured":"no","targets":["method_input:device_add#/methods/device_add/args/additionalProperties"]},
"group#22339c3204694478c1bac16ef98b598947461a6f69f9e1f8279fcab710ad82dc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22339c3204694478c1bac16ef98b598947461a6f69f9e1f8279fcab710ad82dc","st":[22,520,3],"unstructured":"yes","targets":["method_input:device_add#/methods/device_add/args/properties/device"]},
"group#c36c20d05003d63ec78bf9328cd598f1919695c1c815b1d3e06a31de3bd57011":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c36c20d05003d63ec78bf9328cd598f1919695c1c815b1d3e06a31de3bd57011","st":[22,970,3],"unstructured":"yes","targets":["method_input:device_add#/methods/device_add/args/properties/path"]},
"group#3c18c8583bd1f01fec2adc24a8341498e8794f376a6463d491f5851fba78b883":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3c18c8583bd1f01fec2adc24a8341498e8794f376a6463d491f5851fba78b883","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns"]},
"group#ec0ac637c4ab3226f43cd67ee5b18971b730d949e101e6b513b991523fa92448":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec0ac637c4ab3226f43cd67ee5b18971b730d949e101e6b513b991523fa92448","st":[65,980,3],"unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord"]},
"group#4fa92246682cfee71d4ade41dd99556ffd65c1231447a6c91d64b58142bf29ab":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4fa92246682cfee71d4ade41dd99556ffd65c1231447a6c91d64b58142bf29ab","st":[58,1000,2],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/additionalProperties","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/additionalProperties","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/additionalProperties"]},
"group#5433a9d8da0665b4f3dd4ac217ca42def6b2ea33bbac38d2419a57e0ae264016":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5433a9d8da0665b4f3dd4ac217ca42def6b2ea33bbac38d2419a57e0ae264016","st":[58,1000,2],"unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/additionalProperties"]},
"group#b34ddd00cb1f098cb7d5e72dd337f45bdfcd5cf2514caed21e6729f277b8e722":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b34ddd00cb1f098cb7d5e72dd337f45bdfcd5cf2514caed21e6729f277b8e722","st":[22,540,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/device"]},
"group#6b3cd2d9a1aeaea0ebc198404d2c0e433b4a1e2e234433d04122e9f73ab44aec":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6b3cd2d9a1aeaea0ebc198404d2c0e433b4a1e2e234433d04122e9f73ab44aec","st":[3,990,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/devices"]},
"group#c3cecf66cc9e6b113fbd11fafee026cb3ef6f4aa2ac85471d4a81e4dd25f6d16":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3cecf66cc9e6b113fbd11fafee026cb3ef6f4aa2ac85471d4a81e4dd25f6d16","st":[59,1000,2],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/devices/items"]},
"group#37e79d7a424c74fe3d4c44e1f8006c79cc3b927c454b1f09aa1898d5a56b1e0b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37e79d7a424c74fe3d4c44e1f8006c79cc3b927c454b1f09aa1898d5a56b1e0b","st":[74,720,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/filesystem_uuid"]},
"group#3fedef0bbcb73344b2eb06bc9bb5b66189789c9083a9608e8ef1bd1d94ce4903":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"3fedef0bbcb73344b2eb06bc9bb5b66189789c9083a9608e8ef1bd1d94ce4903","st":[66,280,3],"unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/operation"]},
"group#1b41f2a1745187a0fc911e44257ebdb00cca765871961464b309c5269c7fd563":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b41f2a1745187a0fc911e44257ebdb00cca765871961464b309c5269c7fd563","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:device_remove#/methods/device_remove/args"]},
"group#e9107b3e832f660a8d7efe3d7a9af2653c326acc890f53c299ae4db5dbc5c0dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9107b3e832f660a8d7efe3d7a9af2653c326acc890f53c299ae4db5dbc5c0dd","st":[58,1000,2],"unstructured":"no","targets":["method_input:device_remove#/methods/device_remove/args/additionalProperties"]},
"group#12009781520892dcc106239d04d397b2edb313308cc66b13817a502f3cde771d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12009781520892dcc106239d04d397b2edb313308cc66b13817a502f3cde771d","st":[22,390,3],"unstructured":"yes","targets":["method_input:device_remove#/methods/device_remove/args/properties/device"]},
"group#f0fa2b0488a96bb04015135ea7adacf45f45933a7ab0f7b8101a54a265f6a6ff":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_658120de71f1c9b992d31eec_structured-v3_21","chunk_sha256":"f1145e7316ca65225639bd16970e7b9182df666bc66319273123db8373b68281","source_sha256":"30ab7edd7332d04cb076f9eff1a41e00855b56ca4187f8fa42ab7beab475b368","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/tutorials/cli.md","version_id":"ver_658120de71f1c9b992d31eec"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f0fa2b0488a96bb04015135ea7adacf45f45933a7ab0f7b8101a54a265f6a6ff","st":[22,940,3],"unstructured":"yes","targets":["method_input:device_remove#/methods/device_remove/args/properties/path"]},
"group#dcd11f699eb6bd3b34f65a27c47bf7bd32ac37d321458e37617e045fe0a85cdd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dcd11f699eb6bd3b34f65a27c47bf7bd32ac37d321458e37617e045fe0a85cdd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns"]},
"group#6806166f683270edc2387a6ae230f34ef50840692f1751ddd422df1f1324a3ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6806166f683270edc2387a6ae230f34ef50840692f1751ddd422df1f1324a3ba","st":[58,1000,2],"unstructured":"no","targets":["method_result:device_remove#/methods/device_remove/returns/additionalProperties"]},
"group#d093886405c57de96ca065c1ca432c1966ba7dc1d11e0b4d70b48c423ba4903d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d093886405c57de96ca065c1ca432c1966ba7dc1d11e0b4d70b48c423ba4903d","st":[22,510,3],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/device"]},
"group#dc69dbf7c220d07324db72032c131d79c771afb7dcefb932876d4d68c93c1b36":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc69dbf7c220d07324db72032c131d79c771afb7dcefb932876d4d68c93c1b36","st":[3,970,3],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/devices"]},
"group#4cdc82eddf31d90108e015cc2b238da90323b48152424343e062ff98c645f957":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cdc82eddf31d90108e015cc2b238da90323b48152424343e062ff98c645f957","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:device_remove#/methods/device_remove/returns/properties/devices/items"]},
"group#36397579baa12d17227dc56b8cd66fcbdbd93ea16435ec80605177867c44bb95":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36397579baa12d17227dc56b8cd66fcbdbd93ea16435ec80605177867c44bb95","st":[74,800,3],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/filesystem_uuid"]},
"group#b7bc72a8de3b62aca4fc90332fccae4d1486f9eff68d1b6d9a7d4616b1a377d2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b7bc72a8de3b62aca4fc90332fccae4d1486f9eff68d1b6d9a7d4616b1a377d2","st":[4,350,3],"unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/operation"]},
"group#967d096894546827d9d62171a96680e7e3ab0ac0d72eb3cff01aa89bd05c695b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"967d096894546827d9d62171a96680e7e3ab0ac0d72eb3cff01aa89bd05c695b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:filesystem_df#/methods/filesystem_df/args"]},
"group#d3d0b88688053bc192c6e3747eda7e54b7cc3bc07b0cbd9933b0d7e7753ea5ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d3d0b88688053bc192c6e3747eda7e54b7cc3bc07b0cbd9933b0d7e7753ea5ff","st":[58,1000,2],"unstructured":"no","targets":["method_input:filesystem_df#/methods/filesystem_df/args/additionalProperties"]},
"group#61ea5164853728ec73898c3dc03d6ec594c0cde11e01f49d3412870701d7cecb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61ea5164853728ec73898c3dc03d6ec594c0cde11e01f49d3412870701d7cecb","st":[22,980,3],"unstructured":"yes","targets":["method_input:filesystem_df#/methods/filesystem_df/args/properties/path"]},
"group#ff1e267add49ac7f5ca378ff45da86f5f1fc153fb2635379e374c389fbe329bf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ff1e267add49ac7f5ca378ff45da86f5f1fc153fb2635379e374c389fbe329bf","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:filesystem_df#/methods/filesystem_df/returns"]},
"group#1ebc0252f6417bd63a513f10b44e715e43b8c837b7b1e15b3c21cb7529bba4c3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ebc0252f6417bd63a513f10b44e715e43b8c837b7b1e15b3c21cb7529bba4c3","st":[65,980,3],"unstructured":"unresolved","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord"]},
"group#b538c55fa94c3405c3b59e143ad748d4a4444cd826485cd613fb8dfae96a1213":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b538c55fa94c3405c3b59e143ad748d4a4444cd826485cd613fb8dfae96a1213","st":[58,1000,2],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/additionalProperties","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/additionalProperties"]},
"group#4c20ae6b8a5f53558f2607390848b7372c47bb148e34789c90a0e2ae9a0b5daf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c20ae6b8a5f53558f2607390848b7372c47bb148e34789c90a0e2ae9a0b5daf","st":[58,1000,2],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/additionalProperties"]},
"group#86ce3424a0030626df414d810abff5e0c1a73d058b0ac2771ce0efdfb677efae":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"86ce3424a0030626df414d810abff5e0c1a73d058b0ac2771ce0efdfb677efae","st":[62,810,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/allocated_bytes"]},
"group#9ef62ad01aba43b3b4e089e6e56526123186b66d694bbb73a71581af033fcad8":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_375","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9ef62ad01aba43b3b4e089e6e56526123186b66d694bbb73a71581af033fcad8","st":[74,760,3],"unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/filesystem_uuid"]},
"group#939f512c7e6227eb1cd3245a73c40ad2884da0dcb364c564ead960488dc6f627":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"939f512c7e6227eb1cd3245a73c40ad2884da0dcb364c564ead960488dc6f627","st":[3,1000,3],"unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/spaces"]},
"group#7e95334c4e01cf1fb14746676bfad53ed79899a5120ac5efea331dbce6333b20":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7e95334c4e01cf1fb14746676bfad53ed79899a5120ac5efea331dbce6333b20","st":[59,1000,2],"unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/spaces/items"]},
"group#a20118bf494afc3f5c8aad8bc725be54e0dd1c83840dadd4b8c2eb3d25a44c94":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a20118bf494afc3f5c8aad8bc725be54e0dd1c83840dadd4b8c2eb3d25a44c94","st":[62,740,3],"unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/used_bytes"]},
"group#a1a4b38f0e2f0859d623d5a09c46a0314780707f42b28fcad772b9771d429927":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a1a4b38f0e2f0859d623d5a09c46a0314780707f42b28fcad772b9771d429927","st":[65,1000,2],"unstructured":"no","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args"]},
"group#c7c3dcb527e7f7948c192f8e6dd36f8dc8c08a78fd725b12351288f8062b2e94":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7c3dcb527e7f7948c192f8e6dd36f8dc8c08a78fd725b12351288f8062b2e94","st":[58,1000,2],"unstructured":"no","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args/additionalProperties"]},
"group#3d60ef048e7239e208db57a7ce351a1640c5438f829cf50aaf85f70e680f88c9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d60ef048e7239e208db57a7ce351a1640c5438f829cf50aaf85f70e680f88c9","st":[22,930,3],"unstructured":"yes","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args/properties/path"]},
"group#90c5d7343a5255c352a91c303d80a20ad1f4aa2401bd6605e9c8c181f859a42b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"90c5d7343a5255c352a91c303d80a20ad1f4aa2401bd6605e9c8c181f859a42b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns"]},
"group#091a7ee6076d818c589fd62e2d98aa8202e726c58492ff94c34de532e8d8ae14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"091a7ee6076d818c589fd62e2d98aa8202e726c58492ff94c34de532e8d8ae14","st":[58,1000,2],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/additionalProperties"]},
"group#2cad4e1595a53c7cb45186bcb6923914d4f8d948965dd8ace99523c2e8a0931f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2cad4e1595a53c7cb45186bcb6923914d4f8d948965dd8ace99523c2e8a0931f","st":[62,720,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/allocated_bytes"]},
"group#c1cb35ca5ee578f64ac40c9d9aec879fdfb0ece2f4507421d948ba2f317c8783":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c1cb35ca5ee578f64ac40c9d9aec879fdfb0ece2f4507421d948ba2f317c8783","st":[62,820,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/device_total_bytes"]},
"group#af180180c5d8a14dfffba69ae6838fc4d81a0acb7fe4097b423c1ce2fc586419":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af180180c5d8a14dfffba69ae6838fc4d81a0acb7fe4097b423c1ce2fc586419","st":[3,1000,3],"unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/devices"]},
"group#5f6fc5372287ff9aa04319debcf26c7133d2a8ea5fab95a411bccae5c7839566":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f6fc5372287ff9aa04319debcf26c7133d2a8ea5fab95a411bccae5c7839566","st":[59,1000,2],"unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/devices/items"]},
"group#ed271f754ff7cb90607bd486a688845c86857508bff8665acd952ff3070342ef":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ed271f754ff7cb90607bd486a688845c86857508bff8665acd952ff3070342ef","st":[74,820,3],"unstructured":"unresolved","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/filesystem_uuid"]},
"group#a6eafb7cb2588cd943a35b44ee5bb8c03bab2fcc78549bd61b65a5c47f703416":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6eafb7cb2588cd943a35b44ee5bb8c03bab2fcc78549bd61b65a5c47f703416","st":[30,750,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/generation"]},
"group#31f57974a3955942fe70b05b0bb38ca7f670f1b021d8167a6480189648a04075":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31f57974a3955942fe70b05b0bb38ca7f670f1b021d8167a6480189648a04075","st":[62,850,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/node_size"]},
"group#d8c0361a0fe650367785872c8fb74f52033956f3ba0ce4e0119d273cc3db6111":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8c0361a0fe650367785872c8fb74f52033956f3ba0ce4e0119d273cc3db6111","st":[62,920,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/sector_size"]},
"group#cd900131eccc2a671a627eae7ec037e75610323a1f70522f6c77849fea6507fc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd900131eccc2a671a627eae7ec037e75610323a1f70522f6c77849fea6507fc","st":[3,1000,3],"unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/spaces"]},
"group#9e9849b3d7e5dc170694e9c8ba63bb0a9f394c4d2b978d3c4f4f8a22ffa29cea":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e9849b3d7e5dc170694e9c8ba63bb0a9f394c4d2b978d3c4f4f8a22ffa29cea","st":[59,1000,2],"unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/spaces/items"]},
"group#3907246f399cc49b8257adb72f6278662f19ef0cbddb9fe5a15c9ad7057536bd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3907246f399cc49b8257adb72f6278662f19ef0cbddb9fe5a15c9ad7057536bd","st":[62,720,3],"unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/used_bytes"]},
"group#5856ca4c5b7f8df6e0efe5021d90d4b992f7c293f4bcd4964c8952c5a796eab2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5856ca4c5b7f8df6e0efe5021d90d4b992f7c293f4bcd4964c8952c5a796eab2","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args"]},
"group#402e96111df88f90aa71e4eb6c16b5b375d8e4c521cb6ed5ab1b9d11e762a260":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"402e96111df88f90aa71e4eb6c16b5b375d8e4c521cb6ed5ab1b9d11e762a260","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args/additionalProperties"]},
"group#8aac8474bf6861e302f4642d3509681058de3d625753674d1cf7c8fe69c3236b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8aac8474bf6861e302f4642d3509681058de3d625753674d1cf7c8fe69c3236b","st":[22,930,3],"unstructured":"yes","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args/properties/path"]},
"group#2df97ffadfea2f5f613652365fd162d4db9312219dc6c70195fcb1f53dd54d10":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2df97ffadfea2f5f613652365fd162d4db9312219dc6c70195fcb1f53dd54d10","st":[65,1000,2],"unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns"]},
"group#65fef39d0be27672f34fdbbce34a596c80dcf25df5afcca658a11014ba3b34b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65fef39d0be27672f34fdbbce34a596c80dcf25df5afcca658a11014ba3b34b6","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/additionalProperties"]},
"group#a6423255ad79d48cd7ece280627a4b967aa3ec093ee58906e15fb15c2d3850f1":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_31","chunk_sha256":"1cfa57c132582fb7f8300b7a10f7b36f7d0630e288f50ebf70607b0688d04bf5","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"a6423255ad79d48cd7ece280627a4b967aa3ec093ee58906e15fb15c2d3850f1","st":[74,790,3],"unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/filesystem_uuid"]},
"group#1c6665702eabc9462786caea5c840da663ef8e2c6a7914ae4da84a5dee0e632e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1c6665702eabc9462786caea5c840da663ef8e2c6a7914ae4da84a5dee0e632e","st":[3,1000,3],"unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/subvolumes"]},
"group#62f9e8b2ab0fe63eb72c699258060b21faa4daf875a196a0570d54e89449a531":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62f9e8b2ab0fe63eb72c699258060b21faa4daf875a196a0570d54e89449a531","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/subvolumes/items"]},
"group#14d4bb414a034401723d0441d44f979ec430a13087f6963b81152f5c4d66ebb2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"14d4bb414a034401723d0441d44f979ec430a13087f6963b81152f5c4d66ebb2","st":[8,880,3],"unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/total"]},
"group#7fbb8501af69583de30097dce70083ad0f7f4bc7ce58c9aaef5a80282e0129db":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7fbb8501af69583de30097dce70083ad0f7f4bc7ce58c9aaef5a80282e0129db","st":[65,1000,2],"unstructured":"no","targets":["method_input:scrub_start#/methods/scrub_start/args"]},
"group#cc85f88852b660594a02c8ea67111d90d9e1b129b47cafbb0086243236744cec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc85f88852b660594a02c8ea67111d90d9e1b129b47cafbb0086243236744cec","st":[58,1000,2],"unstructured":"no","targets":["method_input:scrub_start#/methods/scrub_start/args/additionalProperties"]},
"group#1fe6ac356f49497e659e3e348aeb7e46df2f8a913be0cdaeac1712c78b894644":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fe6ac356f49497e659e3e348aeb7e46df2f8a913be0cdaeac1712c78b894644","st":[22,950,3],"unstructured":"yes","targets":["method_input:scrub_start#/methods/scrub_start/args/properties/path"]},
"group#ff532fe94512a6149ec2a280c3080fe3d5ec24c7802e17ae306c4f7bfd03e5ab":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ff532fe94512a6149ec2a280c3080fe3d5ec24c7802e17ae306c4f7bfd03e5ab","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns"]},
"group#d697dd0e3d13b956ce3ebd90ae150a7647e3d18e3a800ef7d7a959a918d8f049":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d697dd0e3d13b956ce3ebd90ae150a7647e3d18e3a800ef7d7a959a918d8f049","st":[65,940,3],"unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord"]},
"group#5132e38c2e24c5b2f895d0b584d6422db0c85e652745a2a8cbfd2d8a2954d23b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5132e38c2e24c5b2f895d0b584d6422db0c85e652745a2a8cbfd2d8a2954d23b","st":[58,1000,2],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/additionalProperties","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/additionalProperties"]},
"group#3f324bb3cd2b04f3919a162e766bc2132046e4ba9d9c8e5fdb506aa4d0b9fb67":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f324bb3cd2b04f3919a162e766bc2132046e4ba9d9c8e5fdb506aa4d0b9fb67","st":[64,720,3],"unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubState","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubState"]},
"group#1cb5a56e32099af6e4f52b0abf806388cfd78ac9cf61468b933e15257735ca56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1cb5a56e32099af6e4f52b0abf806388cfd78ac9cf61468b933e15257735ca56","st":[58,1000,2],"unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/additionalProperties"]},
"group#982f506da89492c07f4603119f1809032f1f0cf870310bf4025412d6d6781453":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"982f506da89492c07f4603119f1809032f1f0cf870310bf4025412d6d6781453","st":[3,990,3],"unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/devices"]},
"group#1c3ac214a0308860555bb92ba45a3c1b8e7e34f62a04549623a4f2a22fe877d2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c3ac214a0308860555bb92ba45a3c1b8e7e34f62a04549623a4f2a22fe877d2","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/devices/items"]},
"group#b1e57bb4bb49c950505383c36ff9e70a3273c1588d5db3dddf2452d91e740234":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b1e57bb4bb49c950505383c36ff9e70a3273c1588d5db3dddf2452d91e740234","st":[74,760,3],"unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/filesystem_uuid"]},
"group#8b26bc9c731714416984a2dbad60cddaffa70b441b7fdc25f90625ac0648cfdc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8b26bc9c731714416984a2dbad60cddaffa70b441b7fdc25f90625ac0648cfdc","st":[64,750,3],"unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/state"]},
"group#855c07f4fd720d412859a068eee66c7991d1540d2e28acdfd30023afa8cbb759":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"855c07f4fd720d412859a068eee66c7991d1540d2e28acdfd30023afa8cbb759","st":[65,1000,2],"unstructured":"no","targets":["method_input:scrub_status#/methods/scrub_status/args"]},
"group#b6a3a27ec6158dbe15e663f1639581e9c60da25061d1f654e50ec7306987adca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6a3a27ec6158dbe15e663f1639581e9c60da25061d1f654e50ec7306987adca","st":[58,1000,2],"unstructured":"no","targets":["method_input:scrub_status#/methods/scrub_status/args/additionalProperties"]},
"group#a5803ef33c8a4c4989a374d029165ca6a733e7fa1ee923bae48b5eef650afc08":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5803ef33c8a4c4989a374d029165ca6a733e7fa1ee923bae48b5eef650afc08","st":[22,970,3],"unstructured":"yes","targets":["method_input:scrub_status#/methods/scrub_status/args/properties/path"]},
"group#295a6ae0248fd44e5b997e28851318b36b2e1916c042c2392c4957544a850b32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"295a6ae0248fd44e5b997e28851318b36b2e1916c042c2392c4957544a850b32","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:scrub_status#/methods/scrub_status/returns"]},
"group#748140864b5a615b64823aea72b5cf64140dddedbbade10297550f2ef2160cf6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"748140864b5a615b64823aea72b5cf64140dddedbbade10297550f2ef2160cf6","st":[58,1000,2],"unstructured":"no","targets":["method_result:scrub_status#/methods/scrub_status/returns/additionalProperties"]},
"group#a2a58f6439dfd9e0294bf9250a1cf662a525595e053446dbded09e8bbc9bc5a9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a2a58f6439dfd9e0294bf9250a1cf662a525595e053446dbded09e8bbc9bc5a9","st":[3,1000,3],"unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/devices"]},
"group#677ac969135c9fd81032fcd62ad9997fdf870a0a5045a121f5a27cc089c200fc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"677ac969135c9fd81032fcd62ad9997fdf870a0a5045a121f5a27cc089c200fc","st":[59,1000,2],"unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/devices/items"]},
"group#972261a328431a0732a8986f7f16b15a6183595b85ca48a74da6d4b7b29b68e0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"972261a328431a0732a8986f7f16b15a6183595b85ca48a74da6d4b7b29b68e0","st":[74,770,3],"unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/filesystem_uuid"]},
"group#59018b07af7a6cf64ab81f7b569a436becc3802c75ea74d061d5bbfed27ed46f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"59018b07af7a6cf64ab81f7b569a436becc3802c75ea74d061d5bbfed27ed46f","st":[59,510,3],"unstructured":"no","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/state"]},
"group#e4b9b4b16a4d0788dc2b404b0e0231d32831eb5c9fbc56ebcde0d66c2effd120":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4b9b4b16a4d0788dc2b404b0e0231d32831eb5c9fbc56ebcde0d66c2effd120","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:snapshot#/methods/snapshot/args"]},
"group#30bb310ca69be9d15d8a72e9d2f7018604c516ec262dc3332e490bf91c2dd1b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"30bb310ca69be9d15d8a72e9d2f7018604c516ec262dc3332e490bf91c2dd1b8","st":[58,1000,2],"unstructured":"no","targets":["method_input:snapshot#/methods/snapshot/args/additionalProperties"]},
"group#7296c89adb683c7439b356d45e580727148f7352d9effc794265f28e8caddbfe":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7296c89adb683c7439b356d45e580727148f7352d9effc794265f28e8caddbfe","st":[22,870,3],"unstructured":"yes","targets":["method_input:snapshot#/methods/snapshot/args/properties/destination"]},
"group#79155bc110dfd422fb4edeef91f753a43191cb9dc7a3a55f5c2bf378bb9e32e3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79155bc110dfd422fb4edeef91f753a43191cb9dc7a3a55f5c2bf378bb9e32e3","st":[1,1000,3],"unstructured":"no","targets":["method_input:snapshot#/methods/snapshot/args/properties/readonly"]},
"group#87c01cabb14824752cc27c5992aba47b61a01373b27c1f1a53e3064ffff0a492":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87c01cabb14824752cc27c5992aba47b61a01373b27c1f1a53e3064ffff0a492","st":[22,840,3],"unstructured":"yes","targets":["method_input:snapshot#/methods/snapshot/args/properties/source"]},
"group#5920ca717fe108ffe59e08b5936f5331bdfa488cee16ddb9a097aa904d6029b0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5920ca717fe108ffe59e08b5936f5331bdfa488cee16ddb9a097aa904d6029b0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:snapshot#/methods/snapshot/returns"]},
"group#8d4d7aa14039abdf4a832a1cdabd9bea105efb77660cb81b752c1d6f7315df8d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d4d7aa14039abdf4a832a1cdabd9bea105efb77660cb81b752c1d6f7315df8d","st":[58,1000,2],"unstructured":"no","targets":["method_result:snapshot#/methods/snapshot/returns/additionalProperties"]},
"group#8fd3597a2df4ca8de0a74f13a3171bb1394b2252642baa62cb4bd0728ddaaf3b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8fd3597a2df4ca8de0a74f13a3171bb1394b2252642baa62cb4bd0728ddaaf3b","st":[66,360,3],"unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/operation"]},
"group#64c8debfe2ad31d4566f5f5997c75cd5f899b8accb121df3c3f59f04f1d311c0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,980],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64c8debfe2ad31d4566f5f5997c75cd5f899b8accb121df3c3f59f04f1d311c0","st":[22,960,3],"unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/path"]},
"group#30b8faf3f8eaacbcfa1eec609734d8fbdc06b37ee79ded7abebd735247fa6e75":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30b8faf3f8eaacbcfa1eec609734d8fbdc06b37ee79ded7abebd735247fa6e75","st":[65,560,3],"unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/subvolume"]},
"group#1e051ed7d720a7baa5d1b7919a0f50160703e5c82a2264e22412833881b7d6d6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1e051ed7d720a7baa5d1b7919a0f50160703e5c82a2264e22412833881b7d6d6","st":[8,980,3],"unstructured":"no","targets":["method_result:snapshot#/methods/snapshot/returns/properties/total_subvolumes"]}
}"####,
    }
}
// End source-owned Jev field context.
