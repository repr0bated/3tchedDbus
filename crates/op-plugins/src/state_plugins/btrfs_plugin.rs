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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"36c3b6200723f1b012d06d0b7f279059973ffeca1ca1f5eeefb4d9d5c75c02d5","unstructured":"no"} */ pub id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26bb409bab74c29639fb19b2a748ecd0bd9d1b372e3d0514729bfb0d115e50e6","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d0215e989a78457351482d68e4022d3aaa4d274c08acc2983f375e3aed79fa9","unstructured":"no"} */ pub parent_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a92e7204068ec7c889aa6b802cb29d759364adb59d14f12ef2717e60dae2b11","unstructured":"no"} */ pub generation: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_221","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d358dea582e437acf67746a3e448fe88575554e88c4bde87291ef18e78544378","unstructured":"yes"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_6","chunk_sha256":"e267eca32b11ed9a03ee2e15e129946235e5c5ac6e5c54ecfd9525eb742d42ab","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"edf053cc0a75c76c6c1984cb3b7e3740d8dc002a778e73d24f63e6cd45ac3487","unstructured":"yes"} */ pub parent_uuid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"644279d0cad3c9c4126584634029e3947a61094f3030a74e2ee6abab708b969e","unstructured":"yes"} */ pub received_uuid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0b02bcb08f05ead26b73d6ebbb6fe18bc86dcc8def3a9eb69a344121811927b","unstructured":"no"} */ pub readonly: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8bb279fa3b6f40035dc94eb69a28064f8322d2b4da5b6cefaa021df7568d271","unstructured":"no"} */ /// Null means no application-level count cap; filesystem/resource constraints still apply.
    pub maximum_supported: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScrubProgressRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d219f3ef1c108df40ffb0322f2a853e0637856abe560f50c15c8f717692905b3","unstructured":"no"} */ pub device_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"05467dc2bf22594845414401e95daed940107ccc06e7aede99c39656eb83caf8","unstructured":"no"} */ pub data_bytes_scrubbed: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"124d167e0075712f1760e7a6cde40503c12f4814f19c75b43e387a216da5cd49","unstructured":"no"} */ pub tree_bytes_scrubbed: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"590d41891225abce02ae56995847d280d4e21e930a451273c0369f3c76c02f9a","unstructured":"no"} */ pub read_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"39445f4aa2ca177b4b31e754b73cdac7d8088719cdc4941734a86daa342e8351","unstructured":"no"} */ pub checksum_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"02398f3b1a04eb0ad389b684bac7c53569eb6d890eec159a2b0ec70b0044bbfe","unstructured":"no"} */ pub verify_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"47e3fc71a9cea673b807e959f1038e50dd253857399b34ccb093b8272da8189f","unstructured":"no"} */ pub uncorrectable_errors: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"36f5e3a2b229780229629cb63f3452e9e2565f6ac8382711ecdca433eabbd493","unstructured":"no"} */ pub corrected_errors: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"84c7ad7b991c7d8aa0cb8bbbd3624758cb4859698da2108a0d5cfdf01b416d80","unstructured":"no"} */ pub expected_chunks: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5ba06d33c25ae1f31a1f2e8a4c7e82442b4c9462634ab8b29c5ccb8e0aaf1b60","unstructured":"no"} */ pub considered_chunks: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7167225339c8ba9a7d77e35071a2583653e1dfdfa3ba26e2888e220b84483d83","unstructured":"no"} */ pub completed_chunks: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09f42b6c4f77868f635514d3fe097a4cb954d68af741be2204bc7d3fd6058023","unstructured":"no"} */ pub flags: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c28a1c8de378b4c68f8c3f8f2b0991c351bda3e13d02a6cb7234244c68e76f7a","unstructured":"no"} */ pub total_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"33fce42854cfb669006010a9a8866c05f65bde8c056ab4ccbd4507fcaf559ae3","unstructured":"no"} */ pub used_bytes: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e40778cae793e355531cd2bc70c262c7900374a8b27e48b2b22b66239ed8dbbf","unstructured":"no"} */ pub id: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_138","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"3b2607eb99cf31e6fa505ce6085a121ee9c159ce3609e4cac01bb453a6c9c89b","unstructured":"unresolved"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7f0d79efd1401e61a22f1f04e494f44f3b6360ad1b2296a66730af0a7dff0d7","unstructured":"yes"} */ pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"39dcf11a8eb193d88d68edac37c43306136579264c193b39d7518faee3e7041c","unstructured":"no"} */ pub total_bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"62bc241fc1c36e7d8fa1659761bda86e40d552660bf4932d32a6421493b92675","unstructured":"no"} */ pub bytes_used: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ebe58d57e7fb126dafeb43d6210d24f598df6e34e9f7b43035021021046db743","unstructured":"no"} */ /// Null means no application-level count cap; filesystem/resource constraints still apply.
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
"group#36c3b6200723f1b012d06d0b7f279059973ffeca1ca1f5eeefb4d9d5c75c02d5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"36c3b6200723f1b012d06d0b7f279059973ffeca1ca1f5eeefb4d9d5c75c02d5","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/id","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/id","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/id"]},
"group#26bb409bab74c29639fb19b2a748ecd0bd9d1b372e3d0514729bfb0d115e50e6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26bb409bab74c29639fb19b2a748ecd0bd9d1b372e3d0514729bfb0d115e50e6","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/name","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/name","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/name"]},
"group#6d0215e989a78457351482d68e4022d3aaa4d274c08acc2983f375e3aed79fa9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d0215e989a78457351482d68e4022d3aaa4d274c08acc2983f375e3aed79fa9","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/parent_id","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/parent_id","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/parent_id"]},
"group#8a92e7204068ec7c889aa6b802cb29d759364adb59d14f12ef2717e60dae2b11":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a92e7204068ec7c889aa6b802cb29d759364adb59d14f12ef2717e60dae2b11","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/generation","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/generation","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/generation"]},
"group#d358dea582e437acf67746a3e448fe88575554e88c4bde87291ef18e78544378":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_221","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d358dea582e437acf67746a3e448fe88575554e88c4bde87291ef18e78544378","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/uuid"]},
"group#edf053cc0a75c76c6c1984cb3b7e3740d8dc002a778e73d24f63e6cd45ac3487":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_6","chunk_sha256":"e267eca32b11ed9a03ee2e15e129946235e5c5ac6e5c54ecfd9525eb742d42ab","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"edf053cc0a75c76c6c1984cb3b7e3740d8dc002a778e73d24f63e6cd45ac3487","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/parent_uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/parent_uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/parent_uuid"]},
"group#644279d0cad3c9c4126584634029e3947a61094f3030a74e2ee6abab708b969e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"644279d0cad3c9c4126584634029e3947a61094f3030a74e2ee6abab708b969e","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/received_uuid","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/received_uuid","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/received_uuid"]},
"group#e0b02bcb08f05ead26b73d6ebbb6fe18bc86dcc8def3a9eb69a344121811927b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0b02bcb08f05ead26b73d6ebbb6fe18bc86dcc8def3a9eb69a344121811927b","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/properties/readonly","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/properties/readonly","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/properties/readonly"]},
"group#d8bb279fa3b6f40035dc94eb69a28064f8322d2b4da5b6cefaa021df7568d271":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8bb279fa3b6f40035dc94eb69a28064f8322d2b4da5b6cefaa021df7568d271","unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/maximum_supported"]},
"group#d219f3ef1c108df40ffb0322f2a853e0637856abe560f50c15c8f717692905b3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d219f3ef1c108df40ffb0322f2a853e0637856abe560f50c15c8f717692905b3","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/device_id","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/device_id"]},
"group#05467dc2bf22594845414401e95daed940107ccc06e7aede99c39656eb83caf8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"05467dc2bf22594845414401e95daed940107ccc06e7aede99c39656eb83caf8","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/data_bytes_scrubbed","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/data_bytes_scrubbed"]},
"group#124d167e0075712f1760e7a6cde40503c12f4814f19c75b43e387a216da5cd49":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"124d167e0075712f1760e7a6cde40503c12f4814f19c75b43e387a216da5cd49","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/tree_bytes_scrubbed","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/tree_bytes_scrubbed"]},
"group#590d41891225abce02ae56995847d280d4e21e930a451273c0369f3c76c02f9a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"590d41891225abce02ae56995847d280d4e21e930a451273c0369f3c76c02f9a","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/read_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/read_errors"]},
"group#39445f4aa2ca177b4b31e754b73cdac7d8088719cdc4941734a86daa342e8351":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"39445f4aa2ca177b4b31e754b73cdac7d8088719cdc4941734a86daa342e8351","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/checksum_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/checksum_errors"]},
"group#02398f3b1a04eb0ad389b684bac7c53569eb6d890eec159a2b0ec70b0044bbfe":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"02398f3b1a04eb0ad389b684bac7c53569eb6d890eec159a2b0ec70b0044bbfe","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/verify_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/verify_errors"]},
"group#47e3fc71a9cea673b807e959f1038e50dd253857399b34ccb093b8272da8189f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"47e3fc71a9cea673b807e959f1038e50dd253857399b34ccb093b8272da8189f","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/uncorrectable_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/uncorrectable_errors"]},
"group#36f5e3a2b229780229629cb63f3452e9e2565f6ac8382711ecdca433eabbd493":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"36f5e3a2b229780229629cb63f3452e9e2565f6ac8382711ecdca433eabbd493","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/properties/corrected_errors","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/properties/corrected_errors"]},
"group#84c7ad7b991c7d8aa0cb8bbbd3624758cb4859698da2108a0d5cfdf01b416d80":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"84c7ad7b991c7d8aa0cb8bbbd3624758cb4859698da2108a0d5cfdf01b416d80","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/expected_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/expected_chunks"]},
"group#5ba06d33c25ae1f31a1f2e8a4c7e82442b4c9462634ab8b29c5ccb8e0aaf1b60":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5ba06d33c25ae1f31a1f2e8a4c7e82442b4c9462634ab8b29c5ccb8e0aaf1b60","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/considered_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/considered_chunks"]},
"group#7167225339c8ba9a7d77e35071a2583653e1dfdfa3ba26e2888e220b84483d83":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7167225339c8ba9a7d77e35071a2583653e1dfdfa3ba26e2888e220b84483d83","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/properties/completed_chunks","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/properties/completed_chunks"]},
"group#09f42b6c4f77868f635514d3fe097a4cb954d68af741be2204bc7d3fd6058023":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09f42b6c4f77868f635514d3fe097a4cb954d68af741be2204bc7d3fd6058023","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/flags","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/flags"]},
"group#c28a1c8de378b4c68f8c3f8f2b0991c351bda3e13d02a6cb7234244c68e76f7a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c28a1c8de378b4c68f8c3f8f2b0991c351bda3e13d02a6cb7234244c68e76f7a","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/total_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/total_bytes"]},
"group#33fce42854cfb669006010a9a8866c05f65bde8c056ab4ccbd4507fcaf559ae3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"33fce42854cfb669006010a9a8866c05f65bde8c056ab4ccbd4507fcaf559ae3","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/properties/used_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/properties/used_bytes"]},
"group#e40778cae793e355531cd2bc70c262c7900374a8b27e48b2b22b66239ed8dbbf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e40778cae793e355531cd2bc70c262c7900374a8b27e48b2b22b66239ed8dbbf","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/id","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/id","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/id"]},
"group#3b2607eb99cf31e6fa505ce6085a121ee9c159ce3609e4cac01bb453a6c9c89b":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_138","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"3b2607eb99cf31e6fa505ce6085a121ee9c159ce3609e4cac01bb453a6c9c89b","unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/uuid","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/uuid","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/uuid"]},
"group#a7f0d79efd1401e61a22f1f04e494f44f3b6360ad1b2296a66730af0a7dff0d7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7f0d79efd1401e61a22f1f04e494f44f3b6360ad1b2296a66730af0a7dff0d7","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/path","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/path","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/path"]},
"group#39dcf11a8eb193d88d68edac37c43306136579264c193b39d7518faee3e7041c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"39dcf11a8eb193d88d68edac37c43306136579264c193b39d7518faee3e7041c","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/total_bytes","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/total_bytes","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/total_bytes"]},
"group#62bc241fc1c36e7d8fa1659761bda86e40d552660bf4932d32a6421493b92675":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"62bc241fc1c36e7d8fa1659761bda86e40d552660bf4932d32a6421493b92675","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/properties/bytes_used","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/properties/bytes_used","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/properties/bytes_used"]},
"group#ebe58d57e7fb126dafeb43d6210d24f598df6e34e9f7b43035021021046db743":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ebe58d57e7fb126dafeb43d6210d24f598df6e34e9f7b43035021021046db743","unstructured":"no","targets":["state#/fields/maximum_subvolumes"]},
"group#9912c819c36fc125fdccd49263e041cee5fd40d54eda26481d0d99dadfc6ba6c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9912c819c36fc125fdccd49263e041cee5fd40d54eda26481d0d99dadfc6ba6c","unstructured":"yes","targets":["state#/fields/deployment_transport"]},
"group#8d0d63dc74720dc1dd868d53a7fdecd5c22fadff229335123c6e348da2360f26":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d0d63dc74720dc1dd868d53a7fdecd5c22fadff229335123c6e348da2360f26","unstructured":"yes","targets":["method_input:balance_start#/methods/balance_start/args"]},
"group#66dab11f57c4a13d6e1415aedc080091c40e77886413b6df7b54273a43e19678":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66dab11f57c4a13d6e1415aedc080091c40e77886413b6df7b54273a43e19678","unstructured":"no","targets":["method_input:balance_start#/methods/balance_start/args/additionalProperties"]},
"group#e065e745117dd4e65c3412b9608a2134358bb9b6ae53d05776e2d7664ea88710":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e065e745117dd4e65c3412b9608a2134358bb9b6ae53d05776e2d7664ea88710","unstructured":"yes","targets":["method_input:balance_start#/methods/balance_start/args/properties/path"]},
"group#95979066aae2d4c37d168fe40cfc50d72c87fa0414142a1a3b2f9df5a8f0bcb0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"95979066aae2d4c37d168fe40cfc50d72c87fa0414142a1a3b2f9df5a8f0bcb0","unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns"]},
"group#2545fafc1635dca984f7598e205bc20d5d431dd79bc51abb5369be07a9157bff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2545fafc1635dca984f7598e205bc20d5d431dd79bc51abb5369be07a9157bff","unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord"]},
"group#e716e128b4ca426ab73ca9047ffdab1c4ae01fbb98b9c1b888eaf7262a7a3518":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e716e128b4ca426ab73ca9047ffdab1c4ae01fbb98b9c1b888eaf7262a7a3518","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceProgressRecord/additionalProperties","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceProgressRecord/additionalProperties"]},
"group#6d9d5e7df64f37018ddff118632348d34e802523089632f5781db51e9b73084a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6d9d5e7df64f37018ddff118632348d34e802523089632f5781db51e9b73084a","unstructured":"yes","targets":["method_result:balance_start#/methods/balance_start/returns/$defs/BalanceState","method_result:balance_status#/methods/balance_status/returns/$defs/BalanceState"]},
"group#7d9e7e79d77e6d659f436e30f4398cde7541d06244508a63d7fd53f948836d3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7d9e7e79d77e6d659f436e30f4398cde7541d06244508a63d7fd53f948836d3c","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/additionalProperties"]},
"group#615090b7bec1a23249f5b3a102b688196bb18a8ced3a6b12152923096bbfbebf":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_31","chunk_sha256":"1cfa57c132582fb7f8300b7a10f7b36f7d0630e288f50ebf70607b0688d04bf5","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"615090b7bec1a23249f5b3a102b688196bb18a8ced3a6b12152923096bbfbebf","unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/properties/filesystem_uuid"]},
"group#2fe9fd15ad8e0a4f9fadc68708110f9df6d16111b449af042a9eeae14649550d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fe9fd15ad8e0a4f9fadc68708110f9df6d16111b449af042a9eeae14649550d","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress"]},
"group#5327d171dc93f9e6c6f25cdc883e98e75cffd676d1a4ee51049cdf3829210a4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5327d171dc93f9e6c6f25cdc883e98e75cffd676d1a4ee51049cdf3829210a4f","unstructured":"unresolved","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress/anyOf/0"]},
"group#187355df9481ce8d20a6b37d90f6ab0d100299f57befd4ec74f1d50b4c19db3b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"187355df9481ce8d20a6b37d90f6ab0d100299f57befd4ec74f1d50b4c19db3b","unstructured":"no","targets":["method_result:balance_start#/methods/balance_start/returns/properties/progress/anyOf/1"]},
"group#86c468796d127cc3159b3666e81270f60db70a351058792d0d91791ad39b25f3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"86c468796d127cc3159b3666e81270f60db70a351058792d0d91791ad39b25f3","unstructured":"yes","targets":["method_result:balance_start#/methods/balance_start/returns/properties/state"]},
"group#116fab988a30fa55bacfc2d8a17b812b7c2bf5e072916ec5bbe7a586612e3e5f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"116fab988a30fa55bacfc2d8a17b812b7c2bf5e072916ec5bbe7a586612e3e5f","unstructured":"no","targets":["method_input:balance_status#/methods/balance_status/args"]},
"group#c5cc797fb868a6837fcdb1cef4f5f5f512fbfdb5d4f498f72c559d2c25fbb903":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5cc797fb868a6837fcdb1cef4f5f5f512fbfdb5d4f498f72c559d2c25fbb903","unstructured":"no","targets":["method_input:balance_status#/methods/balance_status/args/additionalProperties"]},
"group#63cf19d3e82a5eb6f58cc9b99e8746059a53e6496d2054eedfa07e92ee210833":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63cf19d3e82a5eb6f58cc9b99e8746059a53e6496d2054eedfa07e92ee210833","unstructured":"yes","targets":["method_input:balance_status#/methods/balance_status/args/properties/path"]},
"group#a811146ef9b7ba7696284e6d7ae89ff821aad940f852c2ef83418f5db5d22241":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a811146ef9b7ba7696284e6d7ae89ff821aad940f852c2ef83418f5db5d22241","unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns"]},
"group#952077d04c06c2862f7741ebd095d890ed31b35fd0e5c6fe329a0c0bc0cbf4ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"952077d04c06c2862f7741ebd095d890ed31b35fd0e5c6fe329a0c0bc0cbf4ed","unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/additionalProperties"]},
"group#dfc3f94b42919ca59e3b8f6e39880b6aeaa73648f4074011ad310ae6b1269469":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"dfc3f94b42919ca59e3b8f6e39880b6aeaa73648f4074011ad310ae6b1269469","unstructured":"yes","targets":["method_result:balance_status#/methods/balance_status/returns/properties/filesystem_uuid"]},
"group#e6d7c121e76864cfb214075b4244ecfd5c8e76cb7b48a51c812c2d310917523c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6d7c121e76864cfb214075b4244ecfd5c8e76cb7b48a51c812c2d310917523c","unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress"]},
"group#ed6e88e290a031b28588880150bed4ba67965140e3f60b7a6e61d808ff859526":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed6e88e290a031b28588880150bed4ba67965140e3f60b7a6e61d808ff859526","unstructured":"unresolved","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress/anyOf/0"]},
"group#feff78531dfd6deedb86e8b09f292a2bba9a7b765b6e58de681f63cbe3d9ffcb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"feff78531dfd6deedb86e8b09f292a2bba9a7b765b6e58de681f63cbe3d9ffcb","unstructured":"no","targets":["method_result:balance_status#/methods/balance_status/returns/properties/progress/anyOf/1"]},
"group#65a068c579777121936b16fb2b0152259d96f5affeab4409b9a3f1f856e7b97b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"65a068c579777121936b16fb2b0152259d96f5affeab4409b9a3f1f856e7b97b","unstructured":"unresolved","targets":["method_result:balance_status#/methods/balance_status/returns/properties/state"]},
"group#d908303b7d2240e26257a3de01be3f282e48a234771828ef193434fcaca0a3c5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d908303b7d2240e26257a3de01be3f282e48a234771828ef193434fcaca0a3c5","unstructured":"unresolved","targets":["method_input:create_subvolume#/methods/create_subvolume/args"]},
"group#66650fe47a395d19f3f954e0c39bf5a3d3d49c5b4d0aabf817d1e9ff952107d2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66650fe47a395d19f3f954e0c39bf5a3d3d49c5b4d0aabf817d1e9ff952107d2","unstructured":"no","targets":["method_input:create_subvolume#/methods/create_subvolume/args/additionalProperties"]},
"group#f65585a0d10544652500bb95c591807351e8ead3d3521c5ffd67add547e1ff56":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f65585a0d10544652500bb95c591807351e8ead3d3521c5ffd67add547e1ff56","unstructured":"yes","targets":["method_input:create_subvolume#/methods/create_subvolume/args/properties/path"]},
"group#dd9cf1b144489d80b86f6cb87fd257feba3a664300df16b9074cf536b20ba4d3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd9cf1b144489d80b86f6cb87fd257feba3a664300df16b9074cf536b20ba4d3","unstructured":"unresolved","targets":["method_result:create_subvolume#/methods/create_subvolume/returns"]},
"group#92bcad12a54d4c36fc658ddf82ce5abedfe578e41d01dc857287d2c371d7651c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"92bcad12a54d4c36fc658ddf82ce5abedfe578e41d01dc857287d2c371d7651c","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord"]},
"group#9fa959370e1f2e7cacaf31fc746012182b109c4c2cf366b6ebea741e0c5d45bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fa959370e1f2e7cacaf31fc746012182b109c4c2cf366b6ebea741e0c5d45bd","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/$defs/SubvolumeRecord/additionalProperties","method_result:list_subvolumes#/methods/list_subvolumes/returns/$defs/SubvolumeRecord/additionalProperties","method_result:snapshot#/methods/snapshot/returns/$defs/SubvolumeRecord/additionalProperties"]},
"group#058abb16875c75647ae32fc94c618d1aa1d7e28bcfcb911ac93c5818669ce957":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"058abb16875c75647ae32fc94c618d1aa1d7e28bcfcb911ac93c5818669ce957","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/additionalProperties"]},
"group#21aea69ac3068c845cb6d5eb43c296b313bd3e973e058a47b0b4483ab2d1ccdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"21aea69ac3068c845cb6d5eb43c296b313bd3e973e058a47b0b4483ab2d1ccdd","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/operation"]},
"group#deb247ea11628108f151715f3a443a27977cb5ba20cb010d264d196bc249bca6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"deb247ea11628108f151715f3a443a27977cb5ba20cb010d264d196bc249bca6","unstructured":"yes","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/path"]},
"group#6e8d7a5e2503fd966340d307a2b5ce6ace473e8be11d4f875ced8a900f7c4870":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"6e8d7a5e2503fd966340d307a2b5ce6ace473e8be11d4f875ced8a900f7c4870","unstructured":"unresolved","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/subvolume"]},
"group#356958b5e6a7564eff14c1e20a2e134b80f7e39e04273e4afbbaa8cbee664912":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"356958b5e6a7564eff14c1e20a2e134b80f7e39e04273e4afbbaa8cbee664912","unstructured":"no","targets":["method_result:create_subvolume#/methods/create_subvolume/returns/properties/total_subvolumes"]},
"group#7089a8e7bab1961a92199d0857cf0e038cb2e786c8f6a21905d4671e5f08b183":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7089a8e7bab1961a92199d0857cf0e038cb2e786c8f6a21905d4671e5f08b183","unstructured":"no","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args"]},
"group#fec239176dba555bf13f696a95ceb304457a26dd957654f04484bc615c36f7f3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fec239176dba555bf13f696a95ceb304457a26dd957654f04484bc615c36f7f3","unstructured":"no","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args/additionalProperties"]},
"group#5ffb6f038e7132b4b25ac5c7ff03ea01f80b2283200eec377719805e801eeb4f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ffb6f038e7132b4b25ac5c7ff03ea01f80b2283200eec377719805e801eeb4f","unstructured":"yes","targets":["method_input:delete_subvolume#/methods/delete_subvolume/args/properties/path"]},
"group#70ede35726202b8b2ac9e5ad9b3d1e83a90b3e38e995e8758ab30a1e08f58ba0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70ede35726202b8b2ac9e5ad9b3d1e83a90b3e38e995e8758ab30a1e08f58ba0","unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns"]},
"group#c2b006c457aa9ab5d0bfd53e4ac7c254403d1e7e3448b183f7a42f1d6d5d17b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2b006c457aa9ab5d0bfd53e4ac7c254403d1e7e3448b183f7a42f1d6d5d17b7","unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/additionalProperties"]},
"group#2b785917bbe87466d5757974e216bca3a702a3bc06c03c15e29e8acf5064d6f8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b785917bbe87466d5757974e216bca3a702a3bc06c03c15e29e8acf5064d6f8","unstructured":"yes","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/path"]},
"group#fa8fa4a1e127a7e1501329e3ef42ef3bf98e5cb110d2913cf42d2f5a32b414a2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa8fa4a1e127a7e1501329e3ef42ef3bf98e5cb110d2913cf42d2f5a32b414a2","unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/remaining_subvolumes"]},
"group#9112584b954d91ca40e87e5a7d8a28d0931b5d00c8ecfbead397bd45ee5227ef":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9112584b954d91ca40e87e5a7d8a28d0931b5d00c8ecfbead397bd45ee5227ef","unstructured":"no","targets":["method_result:delete_subvolume#/methods/delete_subvolume/returns/properties/removed_subvolume_id"]},
"group#4141c996c7c7641db33db2506f715b8b917f7f153163f8fe9b86288e428f0b5c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4141c996c7c7641db33db2506f715b8b917f7f153163f8fe9b86288e428f0b5c","unstructured":"unresolved","targets":["method_input:device_add#/methods/device_add/args"]},
"group#b83b94fc024c5c96becbe63a1d1ff6214f32311c661a7adb465200ebe6575828":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b83b94fc024c5c96becbe63a1d1ff6214f32311c661a7adb465200ebe6575828","unstructured":"no","targets":["method_input:device_add#/methods/device_add/args/additionalProperties"]},
"group#4c65689fcdbccd0997c4d028c2bc5cc8faf774e36065119a44e71a8e4fe98466":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c65689fcdbccd0997c4d028c2bc5cc8faf774e36065119a44e71a8e4fe98466","unstructured":"yes","targets":["method_input:device_add#/methods/device_add/args/properties/device"]},
"group#c1772d3a1be0a3fd0371de959e867a3633a87d5b45805dd84fdd82861625d2c9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1772d3a1be0a3fd0371de959e867a3633a87d5b45805dd84fdd82861625d2c9","unstructured":"yes","targets":["method_input:device_add#/methods/device_add/args/properties/path"]},
"group#0051917ac639c860600ce558823e949ad27ac7a53510581cc472f9b5205e42df":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0051917ac639c860600ce558823e949ad27ac7a53510581cc472f9b5205e42df","unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns"]},
"group#b7741f2993acc8a449279042ed2710090d8d11706ec5d7c247130f117695c7a7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7741f2993acc8a449279042ed2710090d8d11706ec5d7c247130f117695c7a7","unstructured":"unresolved","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord"]},
"group#91b79bb9c9cd542270b357f3c297da792ff973c4a81dfc5f344e3ebefce68223":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"91b79bb9c9cd542270b357f3c297da792ff973c4a81dfc5f344e3ebefce68223","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/$defs/DeviceRecord/additionalProperties","method_result:device_remove#/methods/device_remove/returns/$defs/DeviceRecord/additionalProperties","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/DeviceRecord/additionalProperties"]},
"group#673f3cd3903d13c369c284c0fb804ebd95ce024da4a9e96c42e063082df0db9c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"673f3cd3903d13c369c284c0fb804ebd95ce024da4a9e96c42e063082df0db9c","unstructured":"no","targets":["method_result:device_add#/methods/device_add/returns/additionalProperties"]},
"group#b9c795d3c0503f476ac05a8608d16caa92ff2f486411c463246f7633afc24a73":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9c795d3c0503f476ac05a8608d16caa92ff2f486411c463246f7633afc24a73","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/device"]},
"group#c3a121674ee1a5fcc2e5b765c5b7a32c08367fea8bc65645a3d246e248ffaae2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c3a121674ee1a5fcc2e5b765c5b7a32c08367fea8bc65645a3d246e248ffaae2","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/devices"]},
"group#5bf0b8c30b3e50f83af506cb5548ba95de1803a816de8f16ff302b2b6816cac1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bf0b8c30b3e50f83af506cb5548ba95de1803a816de8f16ff302b2b6816cac1","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/devices/items"]},
"group#10a1acbb0dda3a93621a359f89b1f2ee0407824a778b7a6b1e968cf241ec47a3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10a1acbb0dda3a93621a359f89b1f2ee0407824a778b7a6b1e968cf241ec47a3","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/filesystem_uuid"]},
"group#9d6a577d72d6a198e9c51b562d7a3100d9b1f40cfe4d8e31b3557db4ab9500a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9d6a577d72d6a198e9c51b562d7a3100d9b1f40cfe4d8e31b3557db4ab9500a8","unstructured":"yes","targets":["method_result:device_add#/methods/device_add/returns/properties/operation"]},
"group#0d4b2275e606649265b753cc4b0b224dde8b891a12059c39ce7d3cfeac958a92":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0d4b2275e606649265b753cc4b0b224dde8b891a12059c39ce7d3cfeac958a92","unstructured":"unresolved","targets":["method_input:device_remove#/methods/device_remove/args"]},
"group#fea46f53f0bc684821ef9f125dda7ac311d055437af7097bf0576319fa5b826b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fea46f53f0bc684821ef9f125dda7ac311d055437af7097bf0576319fa5b826b","unstructured":"no","targets":["method_input:device_remove#/methods/device_remove/args/additionalProperties"]},
"group#9f185a78b55f6c0752cc0f0c729f13c8193aca19d5d8a237be5da50f947f4001":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f185a78b55f6c0752cc0f0c729f13c8193aca19d5d8a237be5da50f947f4001","unstructured":"yes","targets":["method_input:device_remove#/methods/device_remove/args/properties/device"]},
"group#02fb190bd6dd7ea85aedc48a384b05322ada0d3549b842233e0bb4206a9f9131":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_658120de71f1c9b992d31eec_structured-v3_21","chunk_sha256":"f1145e7316ca65225639bd16970e7b9182df666bc66319273123db8373b68281","source_sha256":"30ab7edd7332d04cb076f9eff1a41e00855b56ca4187f8fa42ab7beab475b368","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/tutorials/cli.md","version_id":"ver_658120de71f1c9b992d31eec"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"02fb190bd6dd7ea85aedc48a384b05322ada0d3549b842233e0bb4206a9f9131","unstructured":"yes","targets":["method_input:device_remove#/methods/device_remove/args/properties/path"]},
"group#0e43c4f81ab5c39c984ea3f5f9670cd7a3e3c1fb3da73d9a10aea9967450423d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e43c4f81ab5c39c984ea3f5f9670cd7a3e3c1fb3da73d9a10aea9967450423d","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns"]},
"group#4d113bff6ad465082d9aa851b1ec7a2761c1c20e49af19ebf71fba8ae509a45c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d113bff6ad465082d9aa851b1ec7a2761c1c20e49af19ebf71fba8ae509a45c","unstructured":"no","targets":["method_result:device_remove#/methods/device_remove/returns/additionalProperties"]},
"group#cba72a16bb7d817a12532b787949be56c5275814d354f3744f2fbf3dbac298c9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cba72a16bb7d817a12532b787949be56c5275814d354f3744f2fbf3dbac298c9","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/device"]},
"group#8b8b0ae7b6569e8267edd64f9e01c5662aa896afcdeb094c4881b174a04b8c24":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b8b0ae7b6569e8267edd64f9e01c5662aa896afcdeb094c4881b174a04b8c24","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/devices"]},
"group#fd36740cf3e6426e215759c861f37ed167b7db5b57b8e8195c18afd1c1da3d5b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd36740cf3e6426e215759c861f37ed167b7db5b57b8e8195c18afd1c1da3d5b","unstructured":"unresolved","targets":["method_result:device_remove#/methods/device_remove/returns/properties/devices/items"]},
"group#df98c8bd329a2e3e465e4a09a3084ea38bc5a1e6b1535c93a9d71f85e28b2550":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df98c8bd329a2e3e465e4a09a3084ea38bc5a1e6b1535c93a9d71f85e28b2550","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/filesystem_uuid"]},
"group#7cecc9eba770d1c44151da37c6caf030d2e9fceaee36a220d0a245baf5b7d8bd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7cecc9eba770d1c44151da37c6caf030d2e9fceaee36a220d0a245baf5b7d8bd","unstructured":"yes","targets":["method_result:device_remove#/methods/device_remove/returns/properties/operation"]},
"group#269500b5c9c460e26b7a57926caff6d28426d66f2dceb0adf49de4b6d9d3a7cd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"269500b5c9c460e26b7a57926caff6d28426d66f2dceb0adf49de4b6d9d3a7cd","unstructured":"unresolved","targets":["method_input:filesystem_df#/methods/filesystem_df/args"]},
"group#eec9e73626b0776d44553770189167bfb6fcecd2ade24e807584f45c23f0e4c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eec9e73626b0776d44553770189167bfb6fcecd2ade24e807584f45c23f0e4c4","unstructured":"no","targets":["method_input:filesystem_df#/methods/filesystem_df/args/additionalProperties"]},
"group#777f104b4a5d19b1ecf2f03269305712567afc68276aab85d131df249083d46f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"777f104b4a5d19b1ecf2f03269305712567afc68276aab85d131df249083d46f","unstructured":"yes","targets":["method_input:filesystem_df#/methods/filesystem_df/args/properties/path"]},
"group#90f201dd86d2946d0bc29019dfdf875c3cc369e2414386449eb2ffb1e2682956":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"90f201dd86d2946d0bc29019dfdf875c3cc369e2414386449eb2ffb1e2682956","unstructured":"unresolved","targets":["method_result:filesystem_df#/methods/filesystem_df/returns"]},
"group#b73d11fdb1eb9cc8f6391ad0ba5a8492b035e008adb7e582e1bd9c0a9b3b4c9a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b73d11fdb1eb9cc8f6391ad0ba5a8492b035e008adb7e582e1bd9c0a9b3b4c9a","unstructured":"unresolved","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord"]},
"group#4bbcc2f66661b258ffd574f3c737f7199446918c3c6e3bc1de852a5280d3e3b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4bbcc2f66661b258ffd574f3c737f7199446918c3c6e3bc1de852a5280d3e3b0","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/$defs/SpaceRecord/additionalProperties","method_result:filesystem_usage#/methods/filesystem_usage/returns/$defs/SpaceRecord/additionalProperties"]},
"group#f3f70ee3d9e3ec1d6090037fde0c7dd7784d3866c8065765d730c50f9723ab4a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f3f70ee3d9e3ec1d6090037fde0c7dd7784d3866c8065765d730c50f9723ab4a","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/additionalProperties"]},
"group#5d1da20a746627d464e47f125a702376489aba083909fdb89180afcd89adac03":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5d1da20a746627d464e47f125a702376489aba083909fdb89180afcd89adac03","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/allocated_bytes"]},
"group#89f1032b7eab3c9c311c7873a3492002744cffd6a13cba3362ab309366c44fcc":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_375","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"89f1032b7eab3c9c311c7873a3492002744cffd6a13cba3362ab309366c44fcc","unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/filesystem_uuid"]},
"group#d0b22a34379b9950c2c15f9eaccc7cabccac1c2cf08d3d3e9386517e95033cb2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d0b22a34379b9950c2c15f9eaccc7cabccac1c2cf08d3d3e9386517e95033cb2","unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/spaces"]},
"group#84f56d484a7f4ab291d7b29b87e6f83c058186232847bca50043223c7fd1f436":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"84f56d484a7f4ab291d7b29b87e6f83c058186232847bca50043223c7fd1f436","unstructured":"yes","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/spaces/items"]},
"group#a8b607875fc406ba8501f377a17cfde51fafd484da6e5efc9e30d5ed52db869b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a8b607875fc406ba8501f377a17cfde51fafd484da6e5efc9e30d5ed52db869b","unstructured":"no","targets":["method_result:filesystem_df#/methods/filesystem_df/returns/properties/used_bytes"]},
"group#8e786ff724637d5fdb3f1a19a2d1e6cde74b8ea7fa04120443912dac47345844":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8e786ff724637d5fdb3f1a19a2d1e6cde74b8ea7fa04120443912dac47345844","unstructured":"no","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args"]},
"group#75b818f5115159bbd925c47f7eca17baa468c1f2b3bd6e8f64cb26cc0c25e12c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75b818f5115159bbd925c47f7eca17baa468c1f2b3bd6e8f64cb26cc0c25e12c","unstructured":"no","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args/additionalProperties"]},
"group#66b8702ad6e17c4ab191c19fe72e797357e39c38a448c517894c3042cf9ffd3f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66b8702ad6e17c4ab191c19fe72e797357e39c38a448c517894c3042cf9ffd3f","unstructured":"yes","targets":["method_input:filesystem_usage#/methods/filesystem_usage/args/properties/path"]},
"group#5752ee6ed669646642265eb75206afea5fd2185d059b5b986f02cb6afb64ebbc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5752ee6ed669646642265eb75206afea5fd2185d059b5b986f02cb6afb64ebbc","unstructured":"unresolved","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns"]},
"group#b1c7ee911ca89d918506adc7940b2699cdcf877306a3d896225d39b235bd7e62":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b1c7ee911ca89d918506adc7940b2699cdcf877306a3d896225d39b235bd7e62","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/additionalProperties"]},
"group#d4c8e7325401ae75bfb19fd0cfdab1884919590235f9398766f44347b89305e9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d4c8e7325401ae75bfb19fd0cfdab1884919590235f9398766f44347b89305e9","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/allocated_bytes"]},
"group#4ba616c3cf20a6dd4d7d28f3f60998441ea7b0e649b714bdba133bf83796879c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4ba616c3cf20a6dd4d7d28f3f60998441ea7b0e649b714bdba133bf83796879c","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/device_total_bytes"]},
"group#adcb882d0132bbf4b50acc24cadeba5c27f89ebe6c18a05a085e13463851a141":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"adcb882d0132bbf4b50acc24cadeba5c27f89ebe6c18a05a085e13463851a141","unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/devices"]},
"group#43be8d6ea787f0fb1cc11843bdec921dcf0b1d244fe0eaf21f146017cd633b7d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43be8d6ea787f0fb1cc11843bdec921dcf0b1d244fe0eaf21f146017cd633b7d","unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/devices/items"]},
"group#45bcff524d18f966cbeb7e5a62338aa28b12f2d8ffcdc3d17ea1fb6e507ecf26":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"45bcff524d18f966cbeb7e5a62338aa28b12f2d8ffcdc3d17ea1fb6e507ecf26","unstructured":"unresolved","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/filesystem_uuid"]},
"group#fb8ce255e581c5c167ffc804d95e9de123e4c0fdc2ee39174762c7f76169fdb2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb8ce255e581c5c167ffc804d95e9de123e4c0fdc2ee39174762c7f76169fdb2","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/generation"]},
"group#3350e9dd036819c7aa1e7e7beb7aa811e9f29006dea1d0c04d2b41067ce46cc3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3350e9dd036819c7aa1e7e7beb7aa811e9f29006dea1d0c04d2b41067ce46cc3","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/node_size"]},
"group#ae21724f24b464c86317d5c2a493a70ba13c4079aa89ff205d32d8ebb51c0185":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae21724f24b464c86317d5c2a493a70ba13c4079aa89ff205d32d8ebb51c0185","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/sector_size"]},
"group#0fc57e151e0a1b57938b64844d4c95505a51bcc9c1f7681d98b172a04df196a8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0fc57e151e0a1b57938b64844d4c95505a51bcc9c1f7681d98b172a04df196a8","unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/spaces"]},
"group#75be48cb53521bd1b678884cda2467434e242789457c376654d987f7271253a1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75be48cb53521bd1b678884cda2467434e242789457c376654d987f7271253a1","unstructured":"yes","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/spaces/items"]},
"group#5883c95d678659aa716eafeee7c0a71aa5812c4c9b7c9d00996d9b9d4ae0a2bd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5883c95d678659aa716eafeee7c0a71aa5812c4c9b7c9d00996d9b9d4ae0a2bd","unstructured":"no","targets":["method_result:filesystem_usage#/methods/filesystem_usage/returns/properties/used_bytes"]},
"group#fa9fcefcbbf8dac0199ddf7705c46c6dc6a6fd889fe4dcd7d875413f39b8a082":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa9fcefcbbf8dac0199ddf7705c46c6dc6a6fd889fe4dcd7d875413f39b8a082","unstructured":"unresolved","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args"]},
"group#a244f3e5474b2e023363e2b24e7d6afb5d3401d1202654c1702679b6f440e9fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a244f3e5474b2e023363e2b24e7d6afb5d3401d1202654c1702679b6f440e9fd","unstructured":"no","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args/additionalProperties"]},
"group#8c55a570d96aea6ec31fd849c6503dd28bd356f17e1d76783d9f5bb1821fabb7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c55a570d96aea6ec31fd849c6503dd28bd356f17e1d76783d9f5bb1821fabb7","unstructured":"yes","targets":["method_input:list_subvolumes#/methods/list_subvolumes/args/properties/path"]},
"group#4a2d525221828f8fb6a2efd63e4c68802103786bb03d6d2178b44770be7582dc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a2d525221828f8fb6a2efd63e4c68802103786bb03d6d2178b44770be7582dc","unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns"]},
"group#bec6b2d5cbbea9bab98159fcde651fc296efe2a72edfd88046d55aa1f31d4841":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bec6b2d5cbbea9bab98159fcde651fc296efe2a72edfd88046d55aa1f31d4841","unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/additionalProperties"]},
"group#a42d42763ad8893832afa9d601413c2a498e4b9323d577615c2eddeae6728cca":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_31","chunk_sha256":"1cfa57c132582fb7f8300b7a10f7b36f7d0630e288f50ebf70607b0688d04bf5","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"a42d42763ad8893832afa9d601413c2a498e4b9323d577615c2eddeae6728cca","unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/filesystem_uuid"]},
"group#5072aa185ebd29ac859e6f99f662325e1b1840787d5ef2bed93ebb3b4fd47baf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5072aa185ebd29ac859e6f99f662325e1b1840787d5ef2bed93ebb3b4fd47baf","unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/subvolumes"]},
"group#be1378562f128c0e6a06581625f4e235d80ae2b2b42df6da0a88b13622d223c3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be1378562f128c0e6a06581625f4e235d80ae2b2b42df6da0a88b13622d223c3","unstructured":"unresolved","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/subvolumes/items"]},
"group#50ef3a5c19ec1414b7cd231e17d37abb86c8091e9bf79f222e6638295e140992":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"50ef3a5c19ec1414b7cd231e17d37abb86c8091e9bf79f222e6638295e140992","unstructured":"no","targets":["method_result:list_subvolumes#/methods/list_subvolumes/returns/properties/total"]},
"group#5e26b84be583632f350c107ed1749db8b0593488a7cb453158ea8980eaac4fde":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5e26b84be583632f350c107ed1749db8b0593488a7cb453158ea8980eaac4fde","unstructured":"no","targets":["method_input:scrub_start#/methods/scrub_start/args"]},
"group#25c8605b9aefd6341b3639072dc282faad62fb8eed025d6270098f069c63975c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25c8605b9aefd6341b3639072dc282faad62fb8eed025d6270098f069c63975c","unstructured":"no","targets":["method_input:scrub_start#/methods/scrub_start/args/additionalProperties"]},
"group#384037e081004b9ea00bc99d3a3d4bcd6ca6aaf50f01dce0b8ec6021bc8fd1d8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"384037e081004b9ea00bc99d3a3d4bcd6ca6aaf50f01dce0b8ec6021bc8fd1d8","unstructured":"yes","targets":["method_input:scrub_start#/methods/scrub_start/args/properties/path"]},
"group#580eefffd0a25849f4636da53892460157aaf3605f3c3ff3e83599d0a42d3ab8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"580eefffd0a25849f4636da53892460157aaf3605f3c3ff3e83599d0a42d3ab8","unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns"]},
"group#5f61439dd06852a322824fa08ddb23f93e90f0f92af20bec02bdc9b143da2589":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f61439dd06852a322824fa08ddb23f93e90f0f92af20bec02bdc9b143da2589","unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord"]},
"group#13284e91db17cd7e96130d5c8c489d2c33d9484ab83900416cdc5360164a55ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"13284e91db17cd7e96130d5c8c489d2c33d9484ab83900416cdc5360164a55ac","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubProgressRecord/additionalProperties","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubProgressRecord/additionalProperties"]},
"group#1dec2787d54b80248f49f8cf06d55f6968a05e46f2363e88f9840b564dd2dd62":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1dec2787d54b80248f49f8cf06d55f6968a05e46f2363e88f9840b564dd2dd62","unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/$defs/ScrubState","method_result:scrub_status#/methods/scrub_status/returns/$defs/ScrubState"]},
"group#7a79b923541cb15003454075cee49452474975b0d18ce0c97969a55c5aa1e164":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a79b923541cb15003454075cee49452474975b0d18ce0c97969a55c5aa1e164","unstructured":"no","targets":["method_result:scrub_start#/methods/scrub_start/returns/additionalProperties"]},
"group#6aac97a058626e6029c2cb33ab2e5633ba71ea82957c943cf091d96aba12e1ea":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6aac97a058626e6029c2cb33ab2e5633ba71ea82957c943cf091d96aba12e1ea","unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/devices"]},
"group#4090421616974ffdf981255cd4397680013ebdec6b6084ac0d59cce31d52dc93":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4090421616974ffdf981255cd4397680013ebdec6b6084ac0d59cce31d52dc93","unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/devices/items"]},
"group#fba505dbff82a459763af953d9b3e13399ad6211a2d746924236f53e460e070b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fba505dbff82a459763af953d9b3e13399ad6211a2d746924236f53e460e070b","unstructured":"yes","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/filesystem_uuid"]},
"group#9a90f5ba7cbd3a2b11503ba9be110fccbdd30d2437fb374bf7bfa4cfe6416e74":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9a90f5ba7cbd3a2b11503ba9be110fccbdd30d2437fb374bf7bfa4cfe6416e74","unstructured":"unresolved","targets":["method_result:scrub_start#/methods/scrub_start/returns/properties/state"]},
"group#649ceb8f1d7a0f758a264578a92876caa2c5d5152324819d68656eba3eebf0af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"649ceb8f1d7a0f758a264578a92876caa2c5d5152324819d68656eba3eebf0af","unstructured":"no","targets":["method_input:scrub_status#/methods/scrub_status/args"]},
"group#b7cb310a115c5fe211d7caa82fe9d476d6fe34b80059976f767d9b8173121c7e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7cb310a115c5fe211d7caa82fe9d476d6fe34b80059976f767d9b8173121c7e","unstructured":"no","targets":["method_input:scrub_status#/methods/scrub_status/args/additionalProperties"]},
"group#ff2e731602dd15c6f09839b8744a64f29dcbb327e42200119e4594cbc815c690":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff2e731602dd15c6f09839b8744a64f29dcbb327e42200119e4594cbc815c690","unstructured":"yes","targets":["method_input:scrub_status#/methods/scrub_status/args/properties/path"]},
"group#b943c533ac0ff0b7173d7d5536153469664fd19c9e5099b32604b52bc93ecd8e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b943c533ac0ff0b7173d7d5536153469664fd19c9e5099b32604b52bc93ecd8e","unstructured":"unresolved","targets":["method_result:scrub_status#/methods/scrub_status/returns"]},
"group#c436ba0fe046e573a4bb445569aff26a1550912d002962978fc2f71216c22560":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c436ba0fe046e573a4bb445569aff26a1550912d002962978fc2f71216c22560","unstructured":"no","targets":["method_result:scrub_status#/methods/scrub_status/returns/additionalProperties"]},
"group#8d18b236bf0c71b8be45c0c22ebd59fd94c4fb8b902242f1932e87a6cd82ca36":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d18b236bf0c71b8be45c0c22ebd59fd94c4fb8b902242f1932e87a6cd82ca36","unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/devices"]},
"group#9412a7ba97195e7eadd833e75bfb08b18a3cdaee44a781b4522d73e6d6db6435":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9412a7ba97195e7eadd833e75bfb08b18a3cdaee44a781b4522d73e6d6db6435","unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/devices/items"]},
"group#4484d763cb8d242ba84a3ee718c3055d98f06a2304c2657caebe46c0845462c6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4484d763cb8d242ba84a3ee718c3055d98f06a2304c2657caebe46c0845462c6","unstructured":"yes","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/filesystem_uuid"]},
"group#44b008887753f70800843a93faa4abde189a3e5fe09a61f3a08c2b77accc4045":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"44b008887753f70800843a93faa4abde189a3e5fe09a61f3a08c2b77accc4045","unstructured":"no","targets":["method_result:scrub_status#/methods/scrub_status/returns/properties/state"]},
"group#2a45bfdff2e63fbbaa44d63967727e9385f9fb673139b1b2845b38d7c34890c1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a45bfdff2e63fbbaa44d63967727e9385f9fb673139b1b2845b38d7c34890c1","unstructured":"unresolved","targets":["method_input:snapshot#/methods/snapshot/args"]},
"group#c9df3d4ad24ca2c63e1cffd12566e9ada0e0e34496f7c2ddc71df6fdd9051f06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c9df3d4ad24ca2c63e1cffd12566e9ada0e0e34496f7c2ddc71df6fdd9051f06","unstructured":"no","targets":["method_input:snapshot#/methods/snapshot/args/additionalProperties"]},
"group#ada30b054d8ab7f3052ae351ee4158b21ea3460956547efa7ed7d01f72146ddd":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ada30b054d8ab7f3052ae351ee4158b21ea3460956547efa7ed7d01f72146ddd","unstructured":"yes","targets":["method_input:snapshot#/methods/snapshot/args/properties/destination"]},
"group#b116b6726d8c1ad93dad367a37cb1f89791025dacfb748310d53301177ebd96b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b116b6726d8c1ad93dad367a37cb1f89791025dacfb748310d53301177ebd96b","unstructured":"no","targets":["method_input:snapshot#/methods/snapshot/args/properties/readonly"]},
"group#534833d057cd996354412125dbaff4d91a14b82a91c919a918dbd1983dcd7c53":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"534833d057cd996354412125dbaff4d91a14b82a91c919a918dbd1983dcd7c53","unstructured":"yes","targets":["method_input:snapshot#/methods/snapshot/args/properties/source"]},
"group#10ca4178861b4c86c9ba39837628d456dd5c563597a7eb8fc3f562d46d7b5f5a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"10ca4178861b4c86c9ba39837628d456dd5c563597a7eb8fc3f562d46d7b5f5a","unstructured":"unresolved","targets":["method_result:snapshot#/methods/snapshot/returns"]},
"group#cbcc22503daa2b574d719f556203ba8c559c97c6bf01ec004e6563163aa4fb70":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cbcc22503daa2b574d719f556203ba8c559c97c6bf01ec004e6563163aa4fb70","unstructured":"no","targets":["method_result:snapshot#/methods/snapshot/returns/additionalProperties"]},
"group#2ba523e43cb03e8ba917286e7f19db07516650d46861f50ac62b7de81bae5f03":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2ba523e43cb03e8ba917286e7f19db07516650d46861f50ac62b7de81bae5f03","unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/operation"]},
"group#ac9c9f0e5a566ad2efe440c273da848ada5ba7c9b915d102fe41010d440dc76b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac9c9f0e5a566ad2efe440c273da848ada5ba7c9b915d102fe41010d440dc76b","unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/path"]},
"group#19e744ab424f30bf32f1d8b2475add388dc0c1aaf3627c958302623c01ca446d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19e744ab424f30bf32f1d8b2475add388dc0c1aaf3627c958302623c01ca446d","unstructured":"yes","targets":["method_result:snapshot#/methods/snapshot/returns/properties/subvolume"]},
"group#7b1460ad8f3155e5cc8cb397066f19aa0c3e8280bb930ad3e715827edcfa8a0f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7b1460ad8f3155e5cc8cb397066f19aa0c3e8280bb930ad3e715827edcfa8a0f","unstructured":"no","targets":["method_result:snapshot#/methods/snapshot/returns/properties/total_subvolumes"]}
}"####,
    }
}
// End source-owned Jev field context.
