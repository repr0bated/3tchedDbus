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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3accf093adadc0d800c5c0a67643a29663f992c323359236cd0c82ea3280ea98","unstructured":"no"} */ pub id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ae4903c81a39aa45231767ac86239f0430cf70b5db4549be2f3e6fa7f856daf","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2a1cdd0eecbe70c96415caa380d47d01bc7e0b25aa81368e6713732a8aee4ef","unstructured":"no"} */ pub parent_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f966c7d7963c6b87d246f1359e9248889748955927d02860257f5dafc9d6766","unstructured":"no"} */ pub generation: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_221","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d358dea582e437acf67746a3e448fe88575554e88c4bde87291ef18e78544378","unstructured":"yes"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_6","chunk_sha256":"e267eca32b11ed9a03ee2e15e129946235e5c5ac6e5c54ecfd9525eb742d42ab","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e8a0c217d5fa01e42187cb2c5e3e686c0f07c7d63120f9ad4c7c70f18d96b3ea","unstructured":"yes"} */ pub parent_uuid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"76a55e02937f3d2f1a82776a48837f8533fa8cc877807f3411ef75c80d38e1a5","unstructured":"yes"} */ pub received_uuid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c96e44e9f407d1916e901378a33b85fafedd29352400fbf26e582b005019117c","unstructured":"no"} */ pub readonly: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef1f1c5d15d6cfaff310e6a83d031af429a98937b3185bc1e25fa910b1d795b6","unstructured":"no"} */ /// Null means no application-level count cap; filesystem/resource constraints still apply.
    pub maximum_supported: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScrubProgressRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c634115bf1804a2524650f119f99244cfa6f6f0c9b3d6b49b85234afb6ffd32","unstructured":"no"} */ pub device_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0ac3df94f3d5b986c2cec49aa65db7604012dbf6727fb89eff50678fa725b2ff","unstructured":"no"} */ pub data_bytes_scrubbed: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"35b5391b40a97357777442048adad3ce7ab3870b406b9530dee1081002a922f5","unstructured":"no"} */ pub tree_bytes_scrubbed: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5490aa233583e061c943e535a2f7f77a837a0d22031a6bee1181adabe688aa22","unstructured":"no"} */ pub read_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7dcc1a737d2a82df1a4e16f0c600b7138580637ea06a85717a0ba4b3cebd797b","unstructured":"no"} */ pub checksum_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"64b0068022606e4b9cdac1feb2e21ccde6fa9377c123512d788f76450a0fdb0d","unstructured":"no"} */ pub verify_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f7199e8f13271e6d5231dca27b4096774ad5d6e7c379c909b884fce24fbccc2a","unstructured":"no"} */ pub uncorrectable_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"80b7271d3603cd4231d732910fb62cbcbdf9b0015a216afe6e9cd4ea2e67e4ac","unstructured":"no"} */ pub corrected_errors: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d60df405e83c28e20bde3c72d237c20c6843bcde28a2c7571eb6fb6f8042c6c5","unstructured":"no"} */ pub expected_chunks: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9d88eb90eed02d8d7cefff46507c60fe882d56c07413d74b08b0b16f76afc772","unstructured":"no"} */ pub considered_chunks: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b163445a12bc89b93fd941df7414d85cc85ff231861590ea3764e31d918a8caf","unstructured":"no"} */ pub completed_chunks: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea9cea2bccd57871c303079c6c4bfbd6415c848f8d5c24acf3b96d44212d0e19","unstructured":"no"} */ pub flags: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d0741d06bccb86afda92ae375eda8855a60ee734e6255f6f27ae1b26394baf46","unstructured":"no"} */ pub total_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b9f2a749ba6567ddaa05caa59423d6760c38f029ca5c4714ab8d874d6e7b1471","unstructured":"no"} */ pub used_bytes: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"46f26865b7530d4444b845b2dc408dcefade1de15db5e7111250d14baf0d147f","unstructured":"no"} */ pub id: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_138","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b90727407a8dca4f0e2f1c55d891208b6a8c03cf5b43834b8a6874174261aa00","unstructured":"unresolved"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be3ad929a1d58890b1fb9bd69beda15f0f8e4bc9d4ed35cefaa8a58f3a0de4df","unstructured":"yes"} */ pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4e3cd53be7df3c4b9eb737adf028014193b6d9ed795c3c5c99af91fc3a3383b3","unstructured":"no"} */ pub total_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"152bddc8e8eb804443197d9ef4f782a393ef55e339f2a6d457b22f496eed2935","unstructured":"no"} */ pub bytes_used: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a71c699f12b6b704699bdf7b511425283168e5e9dd527d342475c7bdce5f68e","unstructured":"no"} */ /// Null means no application-level count cap; filesystem/resource constraints still apply.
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
"group#3accf093adadc0d800c5c0a67643a29663f992c323359236cd0c82ea3280ea98":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3accf093adadc0d800c5c0a67643a29663f992c323359236cd0c82ea3280ea98","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/id","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/id","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/id"]},
"group#2ae4903c81a39aa45231767ac86239f0430cf70b5db4549be2f3e6fa7f856daf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ae4903c81a39aa45231767ac86239f0430cf70b5db4549be2f3e6fa7f856daf","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/name","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/name","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/name"]},
"group#a2a1cdd0eecbe70c96415caa380d47d01bc7e0b25aa81368e6713732a8aee4ef":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2a1cdd0eecbe70c96415caa380d47d01bc7e0b25aa81368e6713732a8aee4ef","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/parent_id","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/parent_id","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/parent_id"]},
"group#1f966c7d7963c6b87d246f1359e9248889748955927d02860257f5dafc9d6766":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f966c7d7963c6b87d246f1359e9248889748955927d02860257f5dafc9d6766","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/generation","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/generation","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/generation"]},
"group#d358dea582e437acf67746a3e448fe88575554e88c4bde87291ef18e78544378":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_221","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d358dea582e437acf67746a3e448fe88575554e88c4bde87291ef18e78544378","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/uuid"]},
"group#e8a0c217d5fa01e42187cb2c5e3e686c0f07c7d63120f9ad4c7c70f18d96b3ea":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_6","chunk_sha256":"e267eca32b11ed9a03ee2e15e129946235e5c5ac6e5c54ecfd9525eb742d42ab","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e8a0c217d5fa01e42187cb2c5e3e686c0f07c7d63120f9ad4c7c70f18d96b3ea","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/parent_uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/parent_uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/parent_uuid"]},
"group#76a55e02937f3d2f1a82776a48837f8533fa8cc877807f3411ef75c80d38e1a5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"76a55e02937f3d2f1a82776a48837f8533fa8cc877807f3411ef75c80d38e1a5","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/received_uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/received_uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/received_uuid"]},
"group#c96e44e9f407d1916e901378a33b85fafedd29352400fbf26e582b005019117c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c96e44e9f407d1916e901378a33b85fafedd29352400fbf26e582b005019117c","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/readonly","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/readonly","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/readonly"]},
"group#ef1f1c5d15d6cfaff310e6a83d031af429a98937b3185bc1e25fa910b1d795b6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef1f1c5d15d6cfaff310e6a83d031af429a98937b3185bc1e25fa910b1d795b6","unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/maximum_supported"]},
"group#1c634115bf1804a2524650f119f99244cfa6f6f0c9b3d6b49b85234afb6ffd32":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c634115bf1804a2524650f119f99244cfa6f6f0c9b3d6b49b85234afb6ffd32","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/device_id","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/device_id"]},
"group#0ac3df94f3d5b986c2cec49aa65db7604012dbf6727fb89eff50678fa725b2ff":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0ac3df94f3d5b986c2cec49aa65db7604012dbf6727fb89eff50678fa725b2ff","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/data_bytes_scrubbed","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/data_bytes_scrubbed"]},
"group#35b5391b40a97357777442048adad3ce7ab3870b406b9530dee1081002a922f5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"35b5391b40a97357777442048adad3ce7ab3870b406b9530dee1081002a922f5","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/tree_bytes_scrubbed","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/tree_bytes_scrubbed"]},
"group#5490aa233583e061c943e535a2f7f77a837a0d22031a6bee1181adabe688aa22":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5490aa233583e061c943e535a2f7f77a837a0d22031a6bee1181adabe688aa22","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/read_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/read_errors"]},
"group#7dcc1a737d2a82df1a4e16f0c600b7138580637ea06a85717a0ba4b3cebd797b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7dcc1a737d2a82df1a4e16f0c600b7138580637ea06a85717a0ba4b3cebd797b","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/checksum_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/checksum_errors"]},
"group#64b0068022606e4b9cdac1feb2e21ccde6fa9377c123512d788f76450a0fdb0d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"64b0068022606e4b9cdac1feb2e21ccde6fa9377c123512d788f76450a0fdb0d","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/verify_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/verify_errors"]},
"group#f7199e8f13271e6d5231dca27b4096774ad5d6e7c379c909b884fce24fbccc2a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f7199e8f13271e6d5231dca27b4096774ad5d6e7c379c909b884fce24fbccc2a","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/uncorrectable_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/uncorrectable_errors"]},
"group#80b7271d3603cd4231d732910fb62cbcbdf9b0015a216afe6e9cd4ea2e67e4ac":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"80b7271d3603cd4231d732910fb62cbcbdf9b0015a216afe6e9cd4ea2e67e4ac","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/corrected_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/corrected_errors"]},
"group#d60df405e83c28e20bde3c72d237c20c6843bcde28a2c7571eb6fb6f8042c6c5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d60df405e83c28e20bde3c72d237c20c6843bcde28a2c7571eb6fb6f8042c6c5","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/expected_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/expected_chunks"]},
"group#9d88eb90eed02d8d7cefff46507c60fe882d56c07413d74b08b0b16f76afc772":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9d88eb90eed02d8d7cefff46507c60fe882d56c07413d74b08b0b16f76afc772","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/considered_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/considered_chunks"]},
"group#b163445a12bc89b93fd941df7414d85cc85ff231861590ea3764e31d918a8caf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b163445a12bc89b93fd941df7414d85cc85ff231861590ea3764e31d918a8caf","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/completed_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/completed_chunks"]},
"group#ea9cea2bccd57871c303079c6c4bfbd6415c848f8d5c24acf3b96d44212d0e19":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea9cea2bccd57871c303079c6c4bfbd6415c848f8d5c24acf3b96d44212d0e19","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/flags","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/flags"]},
"group#d0741d06bccb86afda92ae375eda8855a60ee734e6255f6f27ae1b26394baf46":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d0741d06bccb86afda92ae375eda8855a60ee734e6255f6f27ae1b26394baf46","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/total_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/total_bytes"]},
"group#b9f2a749ba6567ddaa05caa59423d6760c38f029ca5c4714ab8d874d6e7b1471":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b9f2a749ba6567ddaa05caa59423d6760c38f029ca5c4714ab8d874d6e7b1471","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/used_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/used_bytes"]},
"group#46f26865b7530d4444b845b2dc408dcefade1de15db5e7111250d14baf0d147f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"46f26865b7530d4444b845b2dc408dcefade1de15db5e7111250d14baf0d147f","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/id","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/id","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/id"]},
"group#b90727407a8dca4f0e2f1c55d891208b6a8c03cf5b43834b8a6874174261aa00":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_138","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b90727407a8dca4f0e2f1c55d891208b6a8c03cf5b43834b8a6874174261aa00","unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/uuid","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/uuid","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/uuid"]},
"group#be3ad929a1d58890b1fb9bd69beda15f0f8e4bc9d4ed35cefaa8a58f3a0de4df":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be3ad929a1d58890b1fb9bd69beda15f0f8e4bc9d4ed35cefaa8a58f3a0de4df","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/path","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/path","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/path"]},
"group#4e3cd53be7df3c4b9eb737adf028014193b6d9ed795c3c5c99af91fc3a3383b3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4e3cd53be7df3c4b9eb737adf028014193b6d9ed795c3c5c99af91fc3a3383b3","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/total_bytes","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/total_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/total_bytes"]},
"group#152bddc8e8eb804443197d9ef4f782a393ef55e339f2a6d457b22f496eed2935":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"152bddc8e8eb804443197d9ef4f782a393ef55e339f2a6d457b22f496eed2935","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/bytes_used","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/bytes_used","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/bytes_used"]},
"group#5a71c699f12b6b704699bdf7b511425283168e5e9dd527d342475c7bdce5f68e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a71c699f12b6b704699bdf7b511425283168e5e9dd527d342475c7bdce5f68e","unstructured":"no","targets":["state#/fields/maximum_subvolumes"]},
"group#74576712757bead30121d8c0466ce84b0146466369efde644176dee526d8e18f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74576712757bead30121d8c0466ce84b0146466369efde644176dee526d8e18f","unstructured":"yes","targets":["state#/fields/deployment_transport"]},
"group#ff386eafee6fe8d8b94c6b441943d12d4e4d2d8035d07a3af24dd74321e369db":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ff386eafee6fe8d8b94c6b441943d12d4e4d2d8035d07a3af24dd74321e369db","unstructured":"yes","targets":["method_input:balance_start#/methods/balance_start/args"]},
"group#1da21a5d7ebb0218612a9cfcf1876053ad88100f93e5e9e5755acc8d673d0f2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1da21a5d7ebb0218612a9cfcf1876053ad88100f93e5e9e5755acc8d673d0f2e","unstructured":"no","targets":["method_input:balance_start#/methods/balance_start/args/additionalProperties"]},
"group#b5af5df0cc8e625a4a16a9d16e66b6f2031aad28c670ed7d6d83a86d5f55020a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5af5df0cc8e625a4a16a9d16e66b6f2031aad28c670ed7d6d83a86d5f55020a","unstructured":"yes","targets":["method_input:balance_start#/methods/balance_start/args/properties/path"]},
"group#4a47ac427af0829d54246715dbc571800da329436b77f885e8ce41c9458f1191":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a47ac427af0829d54246715dbc571800da329436b77f885e8ce41c9458f1191","unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns"]},
"group#4e5b5270920defa2b2431436fe8560c63a7afc595399c5e8e5ed8fa368b9e364":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e5b5270920defa2b2431436fe8560c63a7afc595399c5e8e5ed8fa368b9e364","unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord"]},
"group#a59009938954abb9d01e3741a1724a5b3799df0d6554c333b6fd1c59fb79233d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a59009938954abb9d01e3741a1724a5b3799df0d6554c333b6fd1c59fb79233d","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/additionalProperties","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/additionalProperties"]},
"group#a273aa80a8fc6ef9df37f37508745cd0c3cbee0a6a166fc5b0fd541cc49b0bac":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a273aa80a8fc6ef9df37f37508745cd0c3cbee0a6a166fc5b0fd541cc49b0bac","unstructured":"yes","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceState","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceState"]},
"group#89e402612d438c46a5142e1569761cc7d675bf52f364b4175955bedcbd9934e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"89e402612d438c46a5142e1569761cc7d675bf52f364b4175955bedcbd9934e4","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/additionalProperties"]},
"group#65e72cc765fe8cfa5e6cd933d566c25cbb2116d0ebd76ef89ba21d6dc248e204":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_31","chunk_sha256":"1cfa57c132582fb7f8300b7a10f7b36f7d0630e288f50ebf70607b0688d04bf5","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"65e72cc765fe8cfa5e6cd933d566c25cbb2116d0ebd76ef89ba21d6dc248e204","unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/properties/filesystem_uuid"]},
"group#91897e8e08eb68fd988e8bf235cafcaeb9479179df848bbf1d6305a2983d3364":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91897e8e08eb68fd988e8bf235cafcaeb9479179df848bbf1d6305a2983d3364","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress"]},
"group#5b6357afd035663fc0d60146b541962aa6df8e5856fcd7f77dde0ab62db283b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b6357afd035663fc0d60146b541962aa6df8e5856fcd7f77dde0ab62db283b2","unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress/anyOf/0"]},
"group#eb80abd423d5aa43449264ce8620a841349692d838d42ab2ea64885a5c4e68f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb80abd423d5aa43449264ce8620a841349692d838d42ab2ea64885a5c4e68f0","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress/anyOf/1"]},
"group#543ab5835b711bcf9c637dacbf015a9d4fc1246d672da3e425e9d4f4b7d51bfd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"543ab5835b711bcf9c637dacbf015a9d4fc1246d672da3e425e9d4f4b7d51bfd","unstructured":"yes","targets":["method_result:balance_start#/methods/balance_start/returns/properties/state"]},
"group#92d78d1e3c950be53212c5ece8d61e9f9b0c2ec0d353e38fe1574415bddec86b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"92d78d1e3c950be53212c5ece8d61e9f9b0c2ec0d353e38fe1574415bddec86b","unstructured":"no","targets":["method_input:balance_status#/methods/balance_status/args"]},
"group#b1c9f95f5cc6e1b11736c3358900056525590d8a9a616b52d755d780d001773b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1c9f95f5cc6e1b11736c3358900056525590d8a9a616b52d755d780d001773b","unstructured":"no","targets":["method_input:balance_status#/methods/balance_status/args/additionalProperties"]},
"group#ea1d27ed8d21a802f68118d93693c04d1e4903134fa5bcda9ed35af196e69e16":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea1d27ed8d21a802f68118d93693c04d1e4903134fa5bcda9ed35af196e69e16","unstructured":"yes","targets":["method_input:balance_status#/methods/balance_status/args/properties/path"]},
"group#02284a2daa52c981ec7342f5f8b26064b69c74dad95f6dfc3e0247bfe1edcd21":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"02284a2daa52c981ec7342f5f8b26064b69c74dad95f6dfc3e0247bfe1edcd21","unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns"]},
"group#21464724f2a67de2dccae315809201edf4b2b101ac0b5ae42e6c5e844a22dd6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21464724f2a67de2dccae315809201edf4b2b101ac0b5ae42e6c5e844a22dd6f","unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/additionalProperties"]},
"group#449e3fe24e31e60dc2f12812ea6f2f93cc5b8f4a7f7be7343ddb07fc07d123e3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"449e3fe24e31e60dc2f12812ea6f2f93cc5b8f4a7f7be7343ddb07fc07d123e3","unstructured":"yes","targets":["method_result:balance_status#/methods/balance_status/returns/properties/filesystem_uuid"]},
"group#e95c329c96e81b5e2db6ea817d6ba1e6b93ab2dbd9ce6566e38969852dcc8151":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e95c329c96e81b5e2db6ea817d6ba1e6b93ab2dbd9ce6566e38969852dcc8151","unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress"]},
"group#b336ef7f87ccec71c0a4a1e66e9f4eaae3e8dbcbc58020716015bd15a43baf06":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b336ef7f87ccec71c0a4a1e66e9f4eaae3e8dbcbc58020716015bd15a43baf06","unstructured":"unresolved","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress/anyOf/0"]},
"group#0b8c857d2b90367fb193a6244e472736b2a82af9853a3d0091eb4e52754b14db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b8c857d2b90367fb193a6244e472736b2a82af9853a3d0091eb4e52754b14db","unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress/anyOf/1"]},
"group#195ea797f911bd801478c8377cf7138c7a227ba7fd86ddc74e007d7763f79145":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"195ea797f911bd801478c8377cf7138c7a227ba7fd86ddc74e007d7763f79145","unstructured":"unresolved","targets":["method_result:balance_status#/methods/balance_status/returns/properties/state"]},
"group#40c051777546a1f175044394829088d09b7ce585b759b879ab8fddf9ff181bdc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"40c051777546a1f175044394829088d09b7ce585b759b879ab8fddf9ff181bdc","unstructured":"unresolved","targets":["method_input:create_subvolume#/methods/create_subvolume/args"]},
"group#dd78356711d2e74d49dab0ec5dc18f47a229a561abeeff7deb1a7d5b9d1bae2f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd78356711d2e74d49dab0ec5dc18f47a229a561abeeff7deb1a7d5b9d1bae2f","unstructured":"no","targets":["method_input:create_subvolume#/methods/create_subvolume/args/additionalProperties"]},
"group#4eb1b451f8664b5f86ad134296c261c3fe69255ac4371603d8b082551830a95c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4eb1b451f8664b5f86ad134296c261c3fe69255ac4371603d8b082551830a95c","unstructured":"yes","targets":["method_input:create_subvolume#/methods/create_subvolume/args/properties/path"]},
"group#b8df0d83edce96df791669aa41693e5dc6a4d2f768d0c398f4ae4c79282c3623":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8df0d83edce96df791669aa41693e5dc6a4d2f768d0c398f4ae4c79282c3623","unstructured":"unresolved","targets":["method_result:create_subvolume#/methods/create_subvolume/returns"]},
"group#b579d04afb66fbce98fcf9bfd9833bad15688b6bbf3624de3914b23af110e385":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b579d04afb66fbce98fcf9bfd9833bad15688b6bbf3624de3914b23af110e385","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord"]},
"group#08fcf4462f5d5aad26f8ee7b373a9e6da59cafb0926ca66ec50b86ae0085efd6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08fcf4462f5d5aad26f8ee7b373a9e6da59cafb0926ca66ec50b86ae0085efd6","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/additionalProperties","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/additionalProperties","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/additionalProperties"]},
"group#4a6fd084907f5da2736fdb01932755f429fa979c68a69f8d555b3346854bae48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a6fd084907f5da2736fdb01932755f429fa979c68a69f8d555b3346854bae48","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/additionalProperties"]},
"group#b695bea14c4707d548d28c8b84a1f86679efe463ad21ab32de899897da1b83f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b695bea14c4707d548d28c8b84a1f86679efe463ad21ab32de899897da1b83f6","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/operation"]},
"group#3cc73b82cdf7b836dbbc589d96460237651a08c483e4e93360df9d5e68038dc7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cc73b82cdf7b836dbbc589d96460237651a08c483e4e93360df9d5e68038dc7","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/path"]},
"group#23fc537f2f0de6698af28a7bfe31ddd9c96be87d2c2c3be4fe5e919e0b9cf3b0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"23fc537f2f0de6698af28a7bfe31ddd9c96be87d2c2c3be4fe5e919e0b9cf3b0","unstructured":"unresolved","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/subvolume"]},
"group#61abc4532d1f6db516f2a302c3e2822867553e6981a596dd1acf4317c625d6bb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"61abc4532d1f6db516f2a302c3e2822867553e6981a596dd1acf4317c625d6bb","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/total_subvolumes"]},
"group#f1145e1cecbe893359686302ed5c6dd79f40288421963253d36f4a81e9e02a72":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f1145e1cecbe893359686302ed5c6dd79f40288421963253d36f4a81e9e02a72","unstructured":"no","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args"]},
"group#b92443f847c745c998ae392501e47c652b24bfd7ac36c7a42594a4a9ff289adc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b92443f847c745c998ae392501e47c652b24bfd7ac36c7a42594a4a9ff289adc","unstructured":"no","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args/additionalProperties"]},
"group#a3725d36c9c40a8a69e7738378228aacac2a1cfb8a908c623494e0acb7646666":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3725d36c9c40a8a69e7738378228aacac2a1cfb8a908c623494e0acb7646666","unstructured":"yes","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args/properties/path"]},
"group#0d5d8ecce2f9f2e415b3308577f407b5d5c1df38a9ca8ca8abfdc112531072cb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d5d8ecce2f9f2e415b3308577f407b5d5c1df38a9ca8ca8abfdc112531072cb","unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns"]},
"group#7ff678d696d9a82f81fe8df1d81791d45f50c198aaa1baab0c8e1ad922206f20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ff678d696d9a82f81fe8df1d81791d45f50c198aaa1baab0c8e1ad922206f20","unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/additionalProperties"]},
"group#7f9e0f127e9d67c422118b4815b261526db78c2fc4dc96957e3db8f2cf9b8846":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f9e0f127e9d67c422118b4815b261526db78c2fc4dc96957e3db8f2cf9b8846","unstructured":"yes","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/path"]},
"group#311e0351cd3da3a488749e73fbdbb4334429023e76d5121060cfed4d42e599ac":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"311e0351cd3da3a488749e73fbdbb4334429023e76d5121060cfed4d42e599ac","unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/remaining_subvolumes"]},
"group#63d091acb2c4548e57ec3864b265516f1a2aca856771a5a5d6b5e912fa7449cb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63d091acb2c4548e57ec3864b265516f1a2aca856771a5a5d6b5e912fa7449cb","unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/removed_subvolume_id"]},
"group#c909c1c6886fb8f937f8c43a3ddbb33e917f1d577d8bbc752df2e93b847f048e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c909c1c6886fb8f937f8c43a3ddbb33e917f1d577d8bbc752df2e93b847f048e","unstructured":"unresolved","targets":["method_input:device_add#/methods/device_add/args"]},
"group#9a2c3d5dd2adbf454b1e77b70de9f249cbade78fbe5b706d5bc66c626c58aed5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a2c3d5dd2adbf454b1e77b70de9f249cbade78fbe5b706d5bc66c626c58aed5","unstructured":"no","targets":["method_input:device_add#/methods/device_add/args/additionalProperties"]},
"group#426bade7e33c6c9a313515157ad7600803e7d4983f75f4e66591453ed895f8b3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"426bade7e33c6c9a313515157ad7600803e7d4983f75f4e66591453ed895f8b3","unstructured":"yes","targets":["method_input:device_add#/methods/device_add/args/properties/device"]},
"group#d1df7b503f46d49b16ec76edeb662496e4fa431f7ab0aab3b0b063131af36c35":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1df7b503f46d49b16ec76edeb662496e4fa431f7ab0aab3b0b063131af36c35","unstructured":"yes","targets":["method_input:device_add#/methods/device_add/args/properties/path"]},
"group#0b7cff1ae0b3211252dff0ec1d90c7adcc5f1d027cfa2c502b1adf7ddd214a8f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b7cff1ae0b3211252dff0ec1d90c7adcc5f1d027cfa2c502b1adf7ddd214a8f","unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns"]},
"group#ec9c4f74a6e2d5be357109d4b35ad4278073934817b067cd32ff6942b7ab8e6d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec9c4f74a6e2d5be357109d4b35ad4278073934817b067cd32ff6942b7ab8e6d","unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord"]},
"group#4c6094c3ec38eb5e04ce89c5784c724507fd1619350b78dee7220ca6f065e57c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c6094c3ec38eb5e04ce89c5784c724507fd1619350b78dee7220ca6f065e57c","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/additionalProperties","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/additionalProperties","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/additionalProperties"]},
"group#74965c1ba7d7d880dfa0e7cbb70b0ab3150370a25fb462a0dc4f7f33613260f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"74965c1ba7d7d880dfa0e7cbb70b0ab3150370a25fb462a0dc4f7f33613260f4","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/additionalProperties"]},
"group#3c8476d9d8fbc17d081936ce09ffd45d36105ca685e7da2f7a61b33f9d91a6fb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c8476d9d8fbc17d081936ce09ffd45d36105ca685e7da2f7a61b33f9d91a6fb","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/device"]},
"group#046a21805f88f64c0ca2711bf6cdbe66026d21e13e9e10804b19c1abf146b146":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"046a21805f88f64c0ca2711bf6cdbe66026d21e13e9e10804b19c1abf146b146","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/devices"]},
"group#97cdc7dcd8d98625b48a1784795490acc500d74cb9f08b2a000f2ef2ef7f90ee":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97cdc7dcd8d98625b48a1784795490acc500d74cb9f08b2a000f2ef2ef7f90ee","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/devices/items"]},
"group#7a63636a0261ee12c6e827efbf9d2e0e013c07ae0eaf457fc1234f1c22741ae1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a63636a0261ee12c6e827efbf9d2e0e013c07ae0eaf457fc1234f1c22741ae1","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/filesystem_uuid"]},
"group#b83f90d950ca1e91e40d0a987f0bff899dea46f41df435b461f678478dbb92fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b83f90d950ca1e91e40d0a987f0bff899dea46f41df435b461f678478dbb92fe","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/operation"]},
"group#5c1a36b9a6a51fd2e54664a49de0cf9a9f777995f55b16347efee6c6f36bf222":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5c1a36b9a6a51fd2e54664a49de0cf9a9f777995f55b16347efee6c6f36bf222","unstructured":"unresolved","targets":["method_input:device_remove#/methods/device_remove/args"]},
"group#bee4b943ac2eb5fcd510c7787f894730d04a6cb68605780a52e0b416d0510090":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bee4b943ac2eb5fcd510c7787f894730d04a6cb68605780a52e0b416d0510090","unstructured":"no","targets":["method_input:device_remove#/methods/device_remove/args/additionalProperties"]},
"group#50df54a6943bc1e9194f30156b80a888a0984798962b23ab4a1d9bf95c3144c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50df54a6943bc1e9194f30156b80a888a0984798962b23ab4a1d9bf95c3144c5","unstructured":"yes","targets":["method_input:device_remove#/methods/device_remove/args/properties/device"]},
"group#03ae63cbb0594d31ef06cd9fa73f44fcef61ca102fd8d9e57b7725595401f64d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_658120de71f1c9b992d31eec_structured-v3_21","chunk_sha256":"f1145e7316ca65225639bd16970e7b9182df666bc66319273123db8373b68281","source_sha256":"30ab7edd7332d04cb076f9eff1a41e00855b56ca4187f8fa42ab7beab475b368","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/tutorials/cli.md","version_id":"ver_658120de71f1c9b992d31eec"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"03ae63cbb0594d31ef06cd9fa73f44fcef61ca102fd8d9e57b7725595401f64d","unstructured":"yes","targets":["method_input:device_remove#/methods/device_remove/args/properties/path"]},
"group#2ee3745c4cb3e5ac168e84826359b8f7ccc8cde91062b3d1414e5cc6250e8a49":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ee3745c4cb3e5ac168e84826359b8f7ccc8cde91062b3d1414e5cc6250e8a49","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns"]},
"group#d486a8b9ae061307737065d3ccbdb7ce13606b6032fab287c54d6156fd1a11df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d486a8b9ae061307737065d3ccbdb7ce13606b6032fab287c54d6156fd1a11df","unstructured":"no","targets":["method_result:device_remove#/methods/device_remove/returns/additionalProperties"]},
"group#1e1352b181be6494485fd3f3b11df40414a8f2951836ddf33f7a813bef5c9c4b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e1352b181be6494485fd3f3b11df40414a8f2951836ddf33f7a813bef5c9c4b","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/device"]},
"group#ee12aa29588571eb1fbf47746f491a302b7085a5c99e0618431910b76cadc4d4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ee12aa29588571eb1fbf47746f491a302b7085a5c99e0618431910b76cadc4d4","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/devices"]},
"group#4af2e9fc84a2f719e7b3fae5b5c7ab71abf3c74c96707f1290e5870b038e7ea0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4af2e9fc84a2f719e7b3fae5b5c7ab71abf3c74c96707f1290e5870b038e7ea0","unstructured":"unresolved","targets":["method_result:device_remove#/methods/device_remove/returns/properties/devices/items"]},
"group#8e5c03983f352572377d4fa4d2c3aebfb6f88e74f86d90af3acc423d09da39d1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e5c03983f352572377d4fa4d2c3aebfb6f88e74f86d90af3acc423d09da39d1","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/filesystem_uuid"]},
"group#1cc015fa1dc969dc5dd54cc7fa224ef3bcd9d098079c62dc821b12c6ecd26c54":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1cc015fa1dc969dc5dd54cc7fa224ef3bcd9d098079c62dc821b12c6ecd26c54","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/operation"]},
"group#1ab79aba91f09f680532daf8fc816f4a55b5d32c090c05bdc854fc24e643c780":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ab79aba91f09f680532daf8fc816f4a55b5d32c090c05bdc854fc24e643c780","unstructured":"unresolved","targets":["method_input:filesystem_df#/methods/filesystem_df/args"]},
"group#4c71dfefbe35c5c9ff74241daa5344a3cac0bc16f2ad9c8ab80dbc0e318b2263":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c71dfefbe35c5c9ff74241daa5344a3cac0bc16f2ad9c8ab80dbc0e318b2263","unstructured":"no","targets":["method_input:filesystem_df#/methods/filesystem_df/args/additionalProperties"]},
"group#2476da07e1b4149d33c5c6a1616f1ca11552ef5d5e06700ef4818bd3f26e442b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2476da07e1b4149d33c5c6a1616f1ca11552ef5d5e06700ef4818bd3f26e442b","unstructured":"yes","targets":["method_input:filesystem_df#/methods/filesystem_df/args/properties/path"]},
"group#e77b3b4e46c14cc9761a1de8c06e4ebd464bf5c3b69592c457b9c71c9b6a427d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e77b3b4e46c14cc9761a1de8c06e4ebd464bf5c3b69592c457b9c71c9b6a427d","unstructured":"unresolved","targets":["method_result:filesystem_df#/methods/filesystem_df/returns"]},
"group#7fa8ca70fcce00cf705285b30cabfceeb569e66c41f375302a2c43d7f131b20b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7fa8ca70fcce00cf705285b30cabfceeb569e66c41f375302a2c43d7f131b20b","unstructured":"unresolved","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord"]},
"group#2623528ce0eef8bee4c23fd6745afb6befc74a1e659daf0a9a112f2eaf1c88d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2623528ce0eef8bee4c23fd6745afb6befc74a1e659daf0a9a112f2eaf1c88d8","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/additionalProperties","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/additionalProperties"]},
"group#0870242967d8caa6e9de88636a00e82401a1a000044ac9154955fe376ae5b6bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0870242967d8caa6e9de88636a00e82401a1a000044ac9154955fe376ae5b6bc","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/additionalProperties"]},
"group#7b9597f86106dd1bd02fe78f1fb5abd163633ece32331d381755c6af02eb3144":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7b9597f86106dd1bd02fe78f1fb5abd163633ece32331d381755c6af02eb3144","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/allocated_bytes"]},
"group#8237decb4d174e7edc904aa5828b3b882f53e453a530ff3fb05368f4c6476dfd":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_375","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8237decb4d174e7edc904aa5828b3b882f53e453a530ff3fb05368f4c6476dfd","unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/filesystem_uuid"]},
"group#8275cc9d80a43b13b1d48810f86fbbb63562039b9115f7d8b48f446b28bc12b7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8275cc9d80a43b13b1d48810f86fbbb63562039b9115f7d8b48f446b28bc12b7","unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/spaces"]},
"group#191294825c4bd567cf21ad4cfe2ec35142bd0b1ecf92c9af22c00a38b6ac6685":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"191294825c4bd567cf21ad4cfe2ec35142bd0b1ecf92c9af22c00a38b6ac6685","unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/spaces/items"]},
"group#6abd10e6b2514bd8435d0251192681f7b00fc8cb6b5cf37a283f2e17279af0b4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6abd10e6b2514bd8435d0251192681f7b00fc8cb6b5cf37a283f2e17279af0b4","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/used_bytes"]},
"group#36e2ed25d80ee5efb51acb6dab293239bc25aa76998b6e7973a08a46e6d9ef75":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36e2ed25d80ee5efb51acb6dab293239bc25aa76998b6e7973a08a46e6d9ef75","unstructured":"no","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args"]},
"group#c2848281f0a5bbda0ae9dbde5f3f9032fa128978dc9390c3d94fccad641f19cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2848281f0a5bbda0ae9dbde5f3f9032fa128978dc9390c3d94fccad641f19cf","unstructured":"no","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args/additionalProperties"]},
"group#c64e4d489a0892abd5b0daddd459fbf8359dc34964bb766bd444443b2898ab81":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[20,980],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c64e4d489a0892abd5b0daddd459fbf8359dc34964bb766bd444443b2898ab81","unstructured":"yes","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args/properties/path"]},
"group#c28df34f9fd9fb1118337ee3d1d3af14b701dc5d394f3cbeb044544152721aa7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c28df34f9fd9fb1118337ee3d1d3af14b701dc5d394f3cbeb044544152721aa7","unstructured":"unresolved","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns"]},
"group#da6e50e2d6c0d55ac13cab8b8eaed81f3b9809733f618ebe2b261ad54258d7ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"da6e50e2d6c0d55ac13cab8b8eaed81f3b9809733f618ebe2b261ad54258d7ff","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/additionalProperties"]},
"group#f83a4b7e4f3efcd7980095e2a970bdd461aa42f4a60ec472a1ecee325031eeb5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f83a4b7e4f3efcd7980095e2a970bdd461aa42f4a60ec472a1ecee325031eeb5","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/allocated_bytes"]},
"group#aa130f452cc69d27ea3cdb721edcab6be56fc9df9e5150d8cc82f440862f46cc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"aa130f452cc69d27ea3cdb721edcab6be56fc9df9e5150d8cc82f440862f46cc","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/device_total_bytes"]},
"group#863e6107eba3ddedaa3c45e5aeb54e8611a1f8894cad83dee57b8e5234b2143d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"863e6107eba3ddedaa3c45e5aeb54e8611a1f8894cad83dee57b8e5234b2143d","unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/devices"]},
"group#18da441a3ba884953041c1e72329e9bc7652684f8be5f4bde1c9582ec38a65fc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18da441a3ba884953041c1e72329e9bc7652684f8be5f4bde1c9582ec38a65fc","unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/devices/items"]},
"group#1330afab956a46fdda25e0115ff738d37a3364deef7814f2d45885dd536b50e8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1330afab956a46fdda25e0115ff738d37a3364deef7814f2d45885dd536b50e8","unstructured":"unresolved","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/filesystem_uuid"]},
"group#fb04c66279eec85680a75196853b06d7cf99e6059c2e62fb9a20d89fedccf89b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb04c66279eec85680a75196853b06d7cf99e6059c2e62fb9a20d89fedccf89b","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/generation"]},
"group#d3327d3334b59f63d47e01ff493941aeb7e634268c2215de3ae261706084b0d0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3327d3334b59f63d47e01ff493941aeb7e634268c2215de3ae261706084b0d0","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/node_size"]},
"group#46710096bc9863afb45ad3156509acaafd53cae1ed5b9cc801f2cc5c023636c7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46710096bc9863afb45ad3156509acaafd53cae1ed5b9cc801f2cc5c023636c7","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/sector_size"]},
"group#5fd84509d623ee035361c18bb3a352e2be69d7f6582e29acf4f2f7a18c739d37":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5fd84509d623ee035361c18bb3a352e2be69d7f6582e29acf4f2f7a18c739d37","unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/spaces"]},
"group#0e5871714b9ef0ce400915b7a0131066428461afd859a652ab9ddd6bc92adff5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e5871714b9ef0ce400915b7a0131066428461afd859a652ab9ddd6bc92adff5","unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/spaces/items"]},
"group#3bf8309737b04373dd039743dc2b9ec94460f0dd15793e4880309cc41697ecd2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3bf8309737b04373dd039743dc2b9ec94460f0dd15793e4880309cc41697ecd2","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/used_bytes"]},
"group#4142bebb84ffe8f1e3e94f226b417b78ba15dc4e1fd419918576d1837dea8669":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4142bebb84ffe8f1e3e94f226b417b78ba15dc4e1fd419918576d1837dea8669","unstructured":"unresolved","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args"]},
"group#62c108a62caf5621980522c168e4fa3599f10ac5e15c9ac22ca00ae0fb2a32f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62c108a62caf5621980522c168e4fa3599f10ac5e15c9ac22ca00ae0fb2a32f3","unstructured":"no","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args/additionalProperties"]},
"group#89553042ffcd92548592563bc932e47f14ca930487a9ab1838e30aa622b35ecd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89553042ffcd92548592563bc932e47f14ca930487a9ab1838e30aa622b35ecd","unstructured":"yes","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args/properties/path"]},
"group#499807d46b74c92ef774dbaf302df6e84eafc20b4fec8579ee4dbf805bcd77d4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"499807d46b74c92ef774dbaf302df6e84eafc20b4fec8579ee4dbf805bcd77d4","unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns"]},
"group#429cb095551028c55e9425ad083632722feef90a8ca1248bb65b49b3fe039060":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"429cb095551028c55e9425ad083632722feef90a8ca1248bb65b49b3fe039060","unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/additionalProperties"]},
"group#9eb574aabf6d73c1561a17192cfd7184e5a724e5bbce79cae0d272b1308ef254":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_31","chunk_sha256":"1cfa57c132582fb7f8300b7a10f7b36f7d0630e288f50ebf70607b0688d04bf5","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"9eb574aabf6d73c1561a17192cfd7184e5a724e5bbce79cae0d272b1308ef254","unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/filesystem_uuid"]},
"group#e6f52c4decdc333810cba2961cf82d1341e10bbaf3fa99e32b6c51bfd52a45c0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6f52c4decdc333810cba2961cf82d1341e10bbaf3fa99e32b6c51bfd52a45c0","unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/subvolumes"]},
"group#d6654fc96ed28591531d059c50dc954e42b4f1af219e33d9c02780adcccc2a11":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6654fc96ed28591531d059c50dc954e42b4f1af219e33d9c02780adcccc2a11","unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/subvolumes/items"]},
"group#bb5a594cc045d272cbfa8d40cb34cc794d7c1451c2e1e83c6dee9fcbc2180990":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bb5a594cc045d272cbfa8d40cb34cc794d7c1451c2e1e83c6dee9fcbc2180990","unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/total"]},
"group#0e46b33ea98d475d9c08bb3e1693316b4761a8a35d1ebb8dc6eb30859eb23ba4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e46b33ea98d475d9c08bb3e1693316b4761a8a35d1ebb8dc6eb30859eb23ba4","unstructured":"no","targets":["method_input:scrub_start#/methods/scrub_start/args"]},
"group#81eae252a7b62369fecb0bf920845b83c57e67f96ee5876d0e827278db8d467e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81eae252a7b62369fecb0bf920845b83c57e67f96ee5876d0e827278db8d467e","unstructured":"no","targets":["method_input:scrub_start#/methods/scrub_start/args/additionalProperties"]},
"group#bc0ee65b50e734632f612af54427a20c3daa2eb19793a2f1071e1accfcf97f1b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc0ee65b50e734632f612af54427a20c3daa2eb19793a2f1071e1accfcf97f1b","unstructured":"yes","targets":["method_input:scrub_start#/methods/scrub_start/args/properties/path"]},
"group#69aad01d9b911521411989319b75b6fda141afdffb47196dd52631bd8ba909bc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"69aad01d9b911521411989319b75b6fda141afdffb47196dd52631bd8ba909bc","unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns"]},
"group#c5b90007042dbdd54bc51b33d3744a48d6c1b98dd826d099ccde495ea51ab7c6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5b90007042dbdd54bc51b33d3744a48d6c1b98dd826d099ccde495ea51ab7c6","unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord"]},
"group#d83644e17f254d2c6bfd6f015740b3fcc1a7015533f9779b61b6711014dcb7ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d83644e17f254d2c6bfd6f015740b3fcc1a7015533f9779b61b6711014dcb7ec","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/additionalProperties","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/additionalProperties"]},
"group#bb4d58441c4a7181ea2f484d96117ede91eda3ff9d3f2847c305756366e068ad":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb4d58441c4a7181ea2f484d96117ede91eda3ff9d3f2847c305756366e068ad","unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubState","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubState"]},
"group#a62285ff6c72570091224c1dc8508e654c26fea5f0f6c36f46639f2dd3bdc676":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a62285ff6c72570091224c1dc8508e654c26fea5f0f6c36f46639f2dd3bdc676","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/additionalProperties"]},
"group#8a4e17b342d596244e34cf75f03f88b0df388b00a797e7b12fd0069cfc1d1744":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a4e17b342d596244e34cf75f03f88b0df388b00a797e7b12fd0069cfc1d1744","unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/devices"]},
"group#3a44be1f0041f2f2445049ce60b39b0f8bbf27b76face5819e43cb583adf9933":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a44be1f0041f2f2445049ce60b39b0f8bbf27b76face5819e43cb583adf9933","unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/devices/items"]},
"group#af9441bb2361aea28ee7f5fa87036861651805e964b086aaa4e5e932dcfea89b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"af9441bb2361aea28ee7f5fa87036861651805e964b086aaa4e5e932dcfea89b","unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/filesystem_uuid"]},
"group#63cfa5dfdac5d8e7977c39d8fcd47647e1b5cf8aaa4bb6a0aae657aa099b889f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"63cfa5dfdac5d8e7977c39d8fcd47647e1b5cf8aaa4bb6a0aae657aa099b889f","unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/state"]},
"group#4867143c04522121248ae94ccc072027ec919f87aa5d88888c68742e052b54e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4867143c04522121248ae94ccc072027ec919f87aa5d88888c68742e052b54e8","unstructured":"no","targets":["method_input:scrub_status#/methods/scrub_status/args"]},
"group#dc4f49be3673b42b020c111c569ffa2ac5a0d0844f83e388236c7f9f9bc6374e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc4f49be3673b42b020c111c569ffa2ac5a0d0844f83e388236c7f9f9bc6374e","unstructured":"no","targets":["method_input:scrub_status#/methods/scrub_status/args/additionalProperties"]},
"group#eb367b0acd43287642b7473fb1e9e1e176c471aeb4cb22a6cad51ea7806cc599":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb367b0acd43287642b7473fb1e9e1e176c471aeb4cb22a6cad51ea7806cc599","unstructured":"yes","targets":["method_input:scrub_status#/methods/scrub_status/args/properties/path"]},
"group#811f42771402e86dd1ae7b2b710c9445196619386d9bd232d7a854b1ccb98447":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"811f42771402e86dd1ae7b2b710c9445196619386d9bd232d7a854b1ccb98447","unstructured":"unresolved","targets":["method_result:scrub_status#/methods/scrub_status/returns"]},
"group#9cf25778313a7b6f29c549da7153adc812b5b51874faa64c9d0d3dd025940d9a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cf25778313a7b6f29c549da7153adc812b5b51874faa64c9d0d3dd025940d9a","unstructured":"no","targets":["method_result:scrub_status#/methods/scrub_status/returns/additionalProperties"]},
"group#67544855321e5573765cefea216eed214aa88a136646d76d8e430442fc50c0f7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"67544855321e5573765cefea216eed214aa88a136646d76d8e430442fc50c0f7","unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/devices"]},
"group#cd691258c6e2bd022b92c8aeed30fb88e36e1f1fbea09988b7be96f42c1b3448":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd691258c6e2bd022b92c8aeed30fb88e36e1f1fbea09988b7be96f42c1b3448","unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/devices/items"]},
"group#46023f22696b1d81148767aa95db76912ce8405415d2932c382b97426014d87c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46023f22696b1d81148767aa95db76912ce8405415d2932c382b97426014d87c","unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/filesystem_uuid"]},
"group#64217dddd7a15835b6407c86243e2091a2975a9e42efafc1bc2e6a56365b6b46":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"64217dddd7a15835b6407c86243e2091a2975a9e42efafc1bc2e6a56365b6b46","unstructured":"no","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/state"]},
"group#20bdede779edba7ff7e1bfcfd338bd12c641ed5b480a7dfbaa1673ba962af5b9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"20bdede779edba7ff7e1bfcfd338bd12c641ed5b480a7dfbaa1673ba962af5b9","unstructured":"unresolved","targets":["method_input:snapshot#/methods/snapshot/args"]},
"group#9e943fcd5d89e7331e5f915b582492beec63d895e8147f38b6292a12f3b0a251":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9e943fcd5d89e7331e5f915b582492beec63d895e8147f38b6292a12f3b0a251","unstructured":"no","targets":["method_input:snapshot#/methods/snapshot/args/additionalProperties"]},
"group#4b1fe498c0263ffa2a37b5a5f7b1ae453854093e5a8fa7388cd6c7791a825a34":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b1fe498c0263ffa2a37b5a5f7b1ae453854093e5a8fa7388cd6c7791a825a34","unstructured":"yes","targets":["method_input:snapshot#/methods/snapshot/args/properties/destination"]},
"group#54fe3aaae08272b28bc22b0bdcb6852358b4b2c8d7ba23d286ca3a9a718f7d81":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54fe3aaae08272b28bc22b0bdcb6852358b4b2c8d7ba23d286ca3a9a718f7d81","unstructured":"no","targets":["method_input:snapshot#/methods/snapshot/args/properties/readonly"]},
"group#52103cb827f9e98a83d70e96e65864e867267146abbb040c7f93b134b2c4cf61":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52103cb827f9e98a83d70e96e65864e867267146abbb040c7f93b134b2c4cf61","unstructured":"yes","targets":["method_input:snapshot#/methods/snapshot/args/properties/source"]},
"group#ae3a60f1d75dcc729ca19f3234ea4960c6fcfe864b829bb39b59dbd224c8c043":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ae3a60f1d75dcc729ca19f3234ea4960c6fcfe864b829bb39b59dbd224c8c043","unstructured":"unresolved","targets":["method_result:snapshot#/methods/snapshot/returns"]},
"group#e70aa6a8ad207cb464fcfe023d5ada0e5d3f64978f2b68e4f13e3ebc63f8f75d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e70aa6a8ad207cb464fcfe023d5ada0e5d3f64978f2b68e4f13e3ebc63f8f75d","unstructured":"no","targets":["method_result:snapshot#/methods/snapshot/returns/additionalProperties"]},
"group#eaa3cf144be21b3811c41ae53c2d18cf20db2005017f974e40f606506d13e627":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"eaa3cf144be21b3811c41ae53c2d18cf20db2005017f974e40f606506d13e627","unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/operation"]},
"group#ea48184dcfabc32456bd01183561b4c380b03a61781e98e25a8e8d215e664c38":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,980],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea48184dcfabc32456bd01183561b4c380b03a61781e98e25a8e8d215e664c38","unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/path"]},
"group#561c283a16cd295b57a5f4b93af9ac71a7379217fb81687e73e9f279422fccc9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"561c283a16cd295b57a5f4b93af9ac71a7379217fb81687e73e9f279422fccc9","unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/subvolume"]},
"group#59d64d2587f841a27a29a8b3db4d960f2c5cc092f54f4f75bebb978a023161da":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"59d64d2587f841a27a29a8b3db4d960f2c5cc092f54f4f75bebb978a023161da","unstructured":"no","targets":["method_result:snapshot#/methods/snapshot/returns/properties/total_subvolumes"]}
}"####,
    }
}
// End source-owned Jev field context.
