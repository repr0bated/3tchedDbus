use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::prelude::*;
use sysinfo::{Disks, System};

/// Hardware inventory snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.hardware.schema@v1"))]
#[schemars(extend("x-oscal-category" = "hardware"))]
pub struct HardwareState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_1","chunk_sha256":"063ae88f4f6f3ca8959a07a0a9d33e6dce7d8e847d12e9e7a21aa8093d7aa0c8","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"115470fb1ee538fbe88692b0802bed2ac37236fa893c57d15add75e5d780269a","unstructured":"yes"} */ /// CPU information.
    #[serde(default)]
    #[schemars(
        description = "CPU information",
        extend("x-oscal-subid" = "exp.service.hardware.cpu.render@v1")
    )]
    pub cpu: CpuInfo,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c32340ccde5059b6041583f8f43142645bf1f702135eb7c291d970cc6af6b817","unstructured":"yes"} */ /// Memory information.
    #[serde(default)]
    #[schemars(
        description = "Memory information",
        extend("x-oscal-subid" = "exp.service.hardware.memory.render@v1")
    )]
    pub memory: MemoryInfo,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_e0d058bb9840d4b4c6e4b1a4_structured-v2_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e0d058bb9840d4b4c6e4b1a4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"21b5c1fa5b8eb1a8c33487e382f0a68a41ed4699143e2ad20b557bcda6ab72d2","unstructured":"yes"} */ /// Disk inventory.
    #[serde(default)]
    #[schemars(
        description = "Disk inventory",
        extend("x-oscal-subid" = "exp.service.hardware.disks.render@v1")
    )]
    pub disks: Vec<DiskInfo>,
}

/// CPU information.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
pub struct CpuInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16dcf00d5a91bc2e7d925abd7559036a7ffc80d8406364cdb32d9999a7058604","unstructured":"yes"} */ /// CPU model name.
    #[schemars(
        description = "CPU model name",
        example = &"AMD Ryzen 9 7950X",
        extend("x-oscal-subid" = "exp.service.hardware.cpu.model.declare@v1")
    )]
    pub model: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1bcaf16ace6a92443024221796304f4c09d42a99dafc152d2fa789d2ee83b00","unstructured":"no"} */ /// Number of CPU cores.
    #[schemars(
        description = "Number of CPU cores",
        example = 16,
        extend("x-oscal-subid" = "exp.service.hardware.cpu.cores.declare@v1")
    )]
    pub cores: usize,
}

/// Memory information.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
pub struct MemoryInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"79f9d533b9bb8f172e7f38e8ceabfab0e43a5b6c5d903c028d3b516325a8cbf4","unstructured":"no"} */ /// Total memory in kilobytes.
    #[schemars(
        description = "Total memory in kilobytes",
        example = 33554432,
        extend("x-oscal-subid" = "exp.service.hardware.memory.total-kb.declare@v1")
    )]
    pub total_kb: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1721a3e6d36293e9e10e92c0287079ed10473fc420ebc7d137ad252a99c014ed","unstructured":"no"} */ /// Available memory in kilobytes.
    #[schemars(
        description = "Available memory in kilobytes",
        example = 16777216,
        extend("x-oscal-subid" = "exp.service.hardware.memory.available-kb.declare@v1")
    )]
    pub available_kb: u64,
}

/// Disk information.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DiskInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"85b84e08b50b4d5f6affda320442365e8ab99ab81bbf1016fb9ee9bdf3140aa4","unstructured":"yes"} */ /// Disk device name.
    #[schemars(
        description = "Disk device name",
        example = &"nvme0n1",
        extend("x-oscal-subid" = "exp.service.hardware.disk.name.declare@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37807f681aa26509f2b2bf991a8ed12681289f8f22988475a771134ce206863e","unstructured":"no"} */ /// Capacity of the mounted filesystem in bytes.
    #[schemars(
        description = "Mounted filesystem capacity in bytes",
        example = 1000204886016_i64,
        extend("x-oscal-subid" = "exp.service.hardware.disk.capacity-bytes.declare@v1")
    )]
    pub capacity_bytes: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d03a4b311932daa0d3daacecae29d6d08353f74e28518bd3df7a736ad844c6e6","unstructured":"no"} */ /// Currently available space on the mounted filesystem in bytes.
    pub available_bytes: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"645278f5843d6d20d2ddebcccaa9666de7430971f741b1bfe5429c58d3bb01b6","unstructured":"yes"} */ /// Mount point, if any.
    #[serde(default)]
    #[schemars(
        description = "Mount point, if any",
        example = &"/",
        extend("x-oscal-subid" = "exp.service.hardware.disk.mountpoint.declare@v1")
    )]
    pub mountpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ScanHardwareOutput {
    pub observed_at: String,
    pub inventory: HardwareState,
    /// `observed` means this request took a fresh native snapshot; it does not
    /// claim a kernel hotplug rescan or a mutation.
    pub disposition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RefreshInventoryOutput {
    pub observed_at: String,
    pub inventory: HardwareState,
    /// `observed` means this request took a fresh native snapshot; it does not
    /// claim a kernel hotplug rescan or a mutation.
    pub disposition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ListDevicesOutput {
    pub observed_at: String,
    pub devices: Vec<DiskInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetDeviceInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetDeviceOutput {
    pub observed_at: String,
    pub device: Option<DiskInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetStatsOutput {
    pub observed_at: String,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub disk_count: usize,
}

/// Method output paired with the inventory captured by the same native
/// snapshot. The caller commits `state` before returning `output`.
#[derive(Debug, Clone)]
pub struct HardwareObservedDispatch {
    pub output: serde_json::Value,
    pub state: HardwareState,
}

pub struct HardwarePlugin;

impl Default for HardwarePlugin {
    fn default() -> Self {
        Self
    }
}

impl HardwarePlugin {
    pub fn new() -> Self {
        Self
    }

    fn snapshot() -> Result<(String, HardwareState)> {
        let mut system = System::new();
        system.refresh_memory();
        system.refresh_cpu();
        validate_native_inventory(
            system.total_memory(),
            system.available_memory(),
            system.cpus().len(),
        )?;
        let cpu = system.cpus().first();
        let disks = Disks::new_with_refreshed_list();
        let inventory = HardwareState {
            cpu: CpuInfo {
                model: cpu.and_then(|cpu| nonempty(cpu.brand())),
                cores: system.cpus().len(),
            },
            memory: MemoryInfo {
                total_kb: bytes_to_kib(system.total_memory()),
                available_kb: bytes_to_kib(system.available_memory()),
            },
            disks: disks
                .list()
                .iter()
                .map(|disk| DiskInfo {
                    name: disk.name().to_string_lossy().into_owned(),
                    capacity_bytes: disk.total_space(),
                    available_bytes: disk.available_space(),
                    mountpoint: nonempty(&disk.mount_point().to_string_lossy()),
                })
                .collect(),
        };
        Ok((chrono::Utc::now().to_rfc3339(), inventory))
    }

    pub fn dispatch_hardware_method(
        method: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        Ok(Self::dispatch_hardware_method_observed(method, args)?.output)
    }

    pub fn dispatch_hardware_method_observed(
        method: &str,
        args: &serde_json::Value,
    ) -> Result<HardwareObservedDispatch> {
        let (observed_at, inventory) = Self::snapshot()?;
        Self::dispatch_snapshot_observed(method, args, observed_at, inventory)
    }

    fn dispatch_snapshot_observed(
        method: &str,
        args: &serde_json::Value,
        observed_at: String,
        inventory: HardwareState,
    ) -> Result<HardwareObservedDispatch> {
        validate_hardware_state(&inventory)?;
        let output = Self::dispatch_snapshot(method, args, observed_at, inventory.clone())?;
        Ok(HardwareObservedDispatch {
            output,
            state: inventory,
        })
    }

    fn dispatch_snapshot(
        method: &str,
        args: &serde_json::Value,
        observed_at: String,
        inventory: HardwareState,
    ) -> Result<serde_json::Value> {
        match method {
            "list_devices" => Ok(serde_json::to_value(ListDevicesOutput {
                observed_at,
                devices: inventory.disks.clone(),
            })?),
            "get_device" => {
                let input: GetDeviceInput = serde_json::from_value(args.clone())?;
                if input.name.trim().is_empty() {
                    bail!("device name must not be empty");
                }
                Ok(serde_json::to_value(GetDeviceOutput {
                    observed_at,
                    device: inventory
                        .disks
                        .iter()
                        .find(|disk| disk.name == input.name)
                        .cloned(),
                })?)
            }
            "get_stats" => Ok(serde_json::to_value(GetStatsOutput {
                observed_at,
                cpu: inventory.cpu,
                memory: inventory.memory,
                disk_count: inventory.disks.len(),
            })?),
            "scan_hardware" => Ok(serde_json::to_value(ScanHardwareOutput {
                observed_at,
                inventory,
                disposition: "observed".to_string(),
            })?),
            "refresh_inventory" => Ok(serde_json::to_value(RefreshInventoryOutput {
                observed_at,
                inventory,
                disposition: "observed".to_string(),
            })?),
            _ => bail!("unsupported hardware method: {method}"),
        }
    }
}

fn validate_native_inventory(
    total_memory_bytes: u64,
    available_memory_bytes: u64,
    cpu_count: usize,
) -> Result<()> {
    if total_memory_bytes == 0 {
        bail!("native hardware snapshot reported zero total memory");
    }
    if available_memory_bytes > total_memory_bytes {
        bail!("native hardware snapshot reported available memory greater than total memory");
    }
    if cpu_count == 0 {
        bail!("native hardware snapshot reported no CPUs");
    }
    Ok(())
}

fn validate_hardware_state(inventory: &HardwareState) -> Result<()> {
    if inventory.memory.total_kb == 0 {
        bail!("hardware observation reported zero total memory");
    }
    if inventory.memory.available_kb > inventory.memory.total_kb {
        bail!("hardware observation reported available memory greater than total memory");
    }
    if inventory.cpu.cores == 0 {
        bail!("hardware observation reported no CPU cores");
    }
    Ok(())
}

fn nonempty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn bytes_to_kib(bytes: u64) -> u64 {
    bytes / 1024
}

#[async_trait]
impl StatePlugin for HardwarePlugin {
    fn name(&self) -> &str {
        "hardware"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(hardware_schema().subsidiary(|capability| matches!(capability, "hardware.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "unknown".to_string(),
                desired_hash: "unknown".to_string(),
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
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: Value::null(),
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

/// Derived `hardware` schema from the `HardwareState` struct.
pub fn hardware_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(HardwareState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "hardware",
        "1.0.0",
        "Hardware inventory snapshot",
        &root,
    );

    // Add methods
    use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
    use op_state_store::SideEffect;

    schema.methods.insert(
        "list_devices".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, ListDevicesOutput>(
            "list_devices",
            SideEffect::Read,
            true,
            "hardware.read",
            "obs.service.hardware.device.list@v1",
        ),
    );
    schema.methods.insert(
        "get_device".to_string(),
        method_decl_from_schemars_with_output::<GetDeviceInput, GetDeviceOutput>(
            "get_device",
            SideEffect::Read,
            true,
            "hardware.read",
            "obs.service.hardware.device.get@v1",
        ),
    );
    schema.methods.insert(
        "scan_hardware".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, ScanHardwareOutput>(
            "scan_hardware",
            SideEffect::Read,
            true,
            "hardware.read",
            "obs.service.hardware.scan@v1",
        ),
    );
    schema.methods.insert(
        "get_stats".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, GetStatsOutput>(
            "get_stats",
            SideEffect::Read,
            true,
            "hardware.read",
            "obs.service.hardware.stats@v1",
        ),
    );
    schema.methods.insert(
        "refresh_inventory".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, RefreshInventoryOutput>(
            "refresh_inventory",
            SideEffect::Read,
            true,
            "hardware.read",
            "obs.service.hardware.refresh@v1",
        ),
    );

    schema.capabilities.insert(
        "hardware.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "hardware.read".to_string(),
            description:
                "Grants: list_devices, get_device, scan_hardware, get_stats, refresh_inventory."
                    .to_string(),
        },
    );
    // Publish inventory without mount paths. Array-item rules retain disk
    // identity and capacity fields while withholding other filesystem detail.
    schema.public_state.paths = vec![
        "/cpu/cores".to_string(),
        "/memory".to_string(),
        "/disks/*/name".to_string(),
        "/disks/*/capacity_bytes".to_string(),
        "/disks/*/available_bytes".to_string(),
    ];
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> HardwareState {
        HardwareState {
            cpu: CpuInfo {
                model: Some("fixture-cpu".into()),
                cores: 4,
            },
            memory: MemoryInfo {
                total_kb: 1024,
                available_kb: 512,
            },
            disks: vec![DiskInfo {
                name: "fixture0".into(),
                capacity_bytes: 4096,
                available_bytes: 1024,
                mountpoint: Some("/mnt".into()),
            }],
        }
    }

    #[test]
    fn all_inventory_methods_use_typed_fixture_and_filter_devices() {
        let state = fixture();
        let list = HardwarePlugin::dispatch_snapshot(
            "list_devices",
            &serde_json::json!({}),
            "t".into(),
            state.clone(),
        )
        .unwrap();
        assert_eq!(list["devices"][0]["name"], "fixture0");
        let one = HardwarePlugin::dispatch_snapshot(
            "get_device",
            &serde_json::json!({"name":"fixture0"}),
            "t".into(),
            state.clone(),
        )
        .unwrap();
        assert_eq!(one["device"]["capacity_bytes"], 4096);
        let missing = HardwarePlugin::dispatch_snapshot(
            "get_device",
            &serde_json::json!({"name":"missing"}),
            "t".into(),
            state.clone(),
        )
        .unwrap();
        assert!(missing["device"].is_null());
        let stats = HardwarePlugin::dispatch_snapshot(
            "get_stats",
            &serde_json::json!({}),
            "t".into(),
            state.clone(),
        )
        .unwrap();
        assert_eq!(stats["cpu"]["cores"], 4);
        for method in ["scan_hardware", "refresh_inventory"] {
            let output = HardwarePlugin::dispatch_snapshot(
                method,
                &serde_json::json!({}),
                "t".into(),
                state.clone(),
            )
            .unwrap();
            assert_eq!(output["disposition"], "observed");
            assert_eq!(output["inventory"]["cpu"]["model"], "fixture-cpu");
        }
        assert!(
            HardwarePlugin::dispatch_snapshot(
                "get_device",
                &serde_json::json!({"name":" "}),
                "t".into(),
                state,
            )
            .is_err()
        );
    }

    #[test]
    fn observed_dispatch_pairs_output_with_the_same_complete_inventory() {
        let receipt = HardwarePlugin::dispatch_snapshot_observed(
            "get_stats",
            &serde_json::json!({}),
            "t".into(),
            fixture(),
        )
        .unwrap();
        assert_eq!(receipt.output["cpu"]["cores"], 4);
        assert_eq!(receipt.state.cpu.cores, 4);
        assert_eq!(receipt.state.disks[0].name, "fixture0");
    }

    #[test]
    fn invalid_native_inventory_is_rejected_before_publication() {
        assert!(validate_native_inventory(0, 0, 1).is_err());
        assert!(validate_native_inventory(1024, 1025, 1).is_err());
        assert!(validate_native_inventory(1024, 0, 0).is_err());
        assert!(validate_native_inventory(1024, 0, 1).is_ok());

        let mut invalid = fixture();
        invalid.cpu.cores = 0;
        assert!(
            HardwarePlugin::dispatch_snapshot_observed(
                "get_stats",
                &serde_json::json!({}),
                "t".into(),
                invalid,
            )
            .is_err()
        );

        let mut invalid = fixture();
        invalid.memory.available_kb = invalid.memory.total_kb + 1;
        assert!(
            HardwarePlugin::dispatch_snapshot_observed(
                "get_stats",
                &serde_json::json!({}),
                "t".into(),
                invalid,
            )
            .is_err()
        );
    }

    #[test]
    fn default_and_actual_inventory_satisfy_the_public_policy() {
        for state in [HardwareState::default(), fixture()] {
            let state = simd_json::serde::to_owned_value(&state).unwrap();
            let projected = hardware_schema()
                .project_public_state(&state)
                .unwrap()
                .expect("hardware has an explicit public policy");
            let projected = serde_json::to_value(projected).unwrap();
            assert!(projected["cpu"].get("model").is_none());
            if let Some(disk) = projected["disks"]
                .as_array()
                .and_then(|disks| disks.first())
            {
                assert!(disk.get("mountpoint").is_none());
                assert!(disk.get("name").is_some());
                assert!(disk.get("capacity_bytes").is_some());
                assert!(disk.get("available_bytes").is_some());
            }
        }
    }

    #[test]
    fn schema_method_keys_match_declared_names() {
        let schema = hardware_schema();
        assert_eq!(schema.methods.len(), 5);
        for (key, method) in &schema.methods {
            assert_eq!(key, &method.name);
        }
    }

    #[test]
    fn native_byte_counts_are_converted_to_kibibytes() {
        assert_eq!(bytes_to_kib(2049), 2);
    }

    /// Every `x-oscal-subid` annotation in the derived schema must be a valid
    /// OSCAL subid according to the canonical taxonomy.
    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(HardwareState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        assert!(!subids.is_empty(), "expected at least one subid");
        for subid in subids {
            crate::state_plugins::common::oscal::validate_subid(&subid)
                .unwrap_or_else(|e| panic!("invalid subid {subid}: {e}"));
        }
    }

    fn collect_subids(value: &serde_json::Value, out: &mut Vec<String>) {
        if let serde_json::Value::Object(map) = value {
            if let Some(subid) = map.get("x-oscal-subid").and_then(|v| v.as_str()) {
                out.push(subid.to_string());
            }
            for v in map.values() {
                collect_subids(v, out);
            }
        } else if let serde_json::Value::Array(arr) = value {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("hardware", |_ctx| std::sync::Arc::new(HardwarePlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "hardware",
        contract_sha256: "6436fca1d3bad2dfb23cc9bf32578a731d1efbacb8b7fb924b9e2adeb08fe89c",
        annotations_json: r####"{
"group#115470fb1ee538fbe88692b0802bed2ac37236fa893c57d15add75e5d780269a":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_1","chunk_sha256":"063ae88f4f6f3ca8959a07a0a9d33e6dce7d8e847d12e9e7a21aa8093d7aa0c8","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"115470fb1ee538fbe88692b0802bed2ac37236fa893c57d15add75e5d780269a","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/cpu","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/cpu","state#/fields/cpu"]},
"group#c32340ccde5059b6041583f8f43142645bf1f702135eb7c291d970cc6af6b817":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c32340ccde5059b6041583f8f43142645bf1f702135eb7c291d970cc6af6b817","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/memory","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/memory","state#/fields/memory"]},
"group#21b5c1fa5b8eb1a8c33487e382f0a68a41ed4699143e2ad20b557bcda6ab72d2":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_e0d058bb9840d4b4c6e4b1a4_structured-v2_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e0d058bb9840d4b4c6e4b1a4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"21b5c1fa5b8eb1a8c33487e382f0a68a41ed4699143e2ad20b557bcda6ab72d2","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/disks","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/disks","state#/fields/disks"]},
"group#16dcf00d5a91bc2e7d925abd7559036a7ffc80d8406364cdb32d9999a7058604":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16dcf00d5a91bc2e7d925abd7559036a7ffc80d8406364cdb32d9999a7058604","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo/properties/model","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo/properties/model","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo/properties/model","state#/fields/cpu/field_type/object/model"]},
"group#d1bcaf16ace6a92443024221796304f4c09d42a99dafc152d2fa789d2ee83b00":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1bcaf16ace6a92443024221796304f4c09d42a99dafc152d2fa789d2ee83b00","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo/properties/cores","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo/properties/cores","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo/properties/cores","state#/fields/cpu/field_type/object/cores"]},
"group#79f9d533b9bb8f172e7f38e8ceabfab0e43a5b6c5d903c028d3b516325a8cbf4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"79f9d533b9bb8f172e7f38e8ceabfab0e43a5b6c5d903c028d3b516325a8cbf4","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo/properties/total_kb","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo/properties/total_kb","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo/properties/total_kb","state#/fields/memory/field_type/object/total_kb"]},
"group#1721a3e6d36293e9e10e92c0287079ed10473fc420ebc7d137ad252a99c014ed":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1721a3e6d36293e9e10e92c0287079ed10473fc420ebc7d137ad252a99c014ed","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo/properties/available_kb","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo/properties/available_kb","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo/properties/available_kb","state#/fields/memory/field_type/object/available_kb"]},
"group#85b84e08b50b4d5f6affda320442365e8ab99ab81bbf1016fb9ee9bdf3140aa4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"85b84e08b50b4d5f6affda320442365e8ab99ab81bbf1016fb9ee9bdf3140aa4","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/name","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/name","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/name","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/name","state#/fields/disks/field_type/array/object/name"]},
"group#37807f681aa26509f2b2bf991a8ed12681289f8f22988475a771134ce206863e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37807f681aa26509f2b2bf991a8ed12681289f8f22988475a771134ce206863e","unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/capacity_bytes"]},
"group#d03a4b311932daa0d3daacecae29d6d08353f74e28518bd3df7a736ad844c6e6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d03a4b311932daa0d3daacecae29d6d08353f74e28518bd3df7a736ad844c6e6","unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/available_bytes","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/available_bytes","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/available_bytes","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/available_bytes","state#/fields/disks/field_type/array/object/available_bytes"]},
"group#645278f5843d6d20d2ddebcccaa9666de7430971f741b1bfe5429c58d3bb01b6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"645278f5843d6d20d2ddebcccaa9666de7430971f741b1bfe5429c58d3bb01b6","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/mountpoint","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/mountpoint","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/mountpoint","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/mountpoint","state#/fields/disks/field_type/array/object/mountpoint"]},
"group#20bc504165b023f9db94616648432491889e919b6ff2f1b259bc2f11f3cfb149":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"20bc504165b023f9db94616648432491889e919b6ff2f1b259bc2f11f3cfb149","unstructured":"yes","targets":["state#/fields/disks/field_type/array"]},
"group#2f121a0298b8ca7eba7beb88edb0d595b49c5d90288460c8a21f5a6b6b20be06":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f121a0298b8ca7eba7beb88edb0d595b49c5d90288460c8a21f5a6b6b20be06","unstructured":"no","targets":["state#/fields/disks/field_type/array/object/capacity_bytes"]},
"group#f8fc9ff3a4b535fc2257bee8dbb75201cc997d90d6b55421f7b1afb89489b00d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f8fc9ff3a4b535fc2257bee8dbb75201cc997d90d6b55421f7b1afb89489b00d","unstructured":"yes","targets":["method_input:get_device#/methods/get_device/args"]},
"group#ed0ffd0079baf3c1ceee6f39599a0850fe72f7c3ab6360e4aa6fe22bbc8d30d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ed0ffd0079baf3c1ceee6f39599a0850fe72f7c3ab6360e4aa6fe22bbc8d30d5","unstructured":"yes","targets":["method_input:get_device#/methods/get_device/args/properties/name"]},
"group#b3473e45b2a94b5714f6b3d3e4ef571b2aa0357467584270baf811d1d36e5bc1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b3473e45b2a94b5714f6b3d3e4ef571b2aa0357467584270baf811d1d36e5bc1","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns"]},
"group#6bc540fc6bc961be1a676f42496a883bd63d81837fd9dda2b2878e3dbc769885":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6bc540fc6bc961be1a676f42496a883bd63d81837fd9dda2b2878e3dbc769885","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo"]},
"group#a9a920a17cd505b23b2a0ba1e69f642fee6b99ccb4cefbe8cde11b553b423419":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a9a920a17cd505b23b2a0ba1e69f642fee6b99ccb4cefbe8cde11b553b423419","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/device"]},
"group#efa9a4e427edb302e45d3fd8e69be0e92b862d7dd7b36fbad35e43e3c360d7fe":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"efa9a4e427edb302e45d3fd8e69be0e92b862d7dd7b36fbad35e43e3c360d7fe","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/device/anyOf/0"]},
"group#eb2ac2128f0b435734f37ca47c3519668f195218096fde91b479fd9c703c91f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb2ac2128f0b435734f37ca47c3519668f195218096fde91b479fd9c703c91f2","unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/properties/device/anyOf/1"]},
"group#853ae04ead5580734adf0a7986bb81c0141e395012b457c9f1f9c95821fc1f64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"853ae04ead5580734adf0a7986bb81c0141e395012b457c9f1f9c95821fc1f64","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/observed_at"]},
"group#31fb74dbdf9bc6b9fe25414fd745a4f6a6957e8907a3ef6fb1634bdcd9dda40b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31fb74dbdf9bc6b9fe25414fd745a4f6a6957e8907a3ef6fb1634bdcd9dda40b","unstructured":"yes","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#1009127fa0f1e01cc965fb1bda67bc25cdb37f6d4f2abc65f0b41236b8f20dbc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1009127fa0f1e01cc965fb1bda67bc25cdb37f6d4f2abc65f0b41236b8f20dbc","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#724953638c334baa4718b2209d35685180a84dea57a47b9bfa36243710daa73d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"724953638c334baa4718b2209d35685180a84dea57a47b9bfa36243710daa73d","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo"]},
"group#5e96da656039f669aed7e888648614aca01dc8ebec3964a4e8fee1298b9e7cb1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5e96da656039f669aed7e888648614aca01dc8ebec3964a4e8fee1298b9e7cb1","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo"]},
"group#800c11548ace75c3f28acbfec3024a687e364f77b2db35462a39d4cdcf0067f6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"800c11548ace75c3f28acbfec3024a687e364f77b2db35462a39d4cdcf0067f6","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/cpu"]},
"group#2100f7eead9ecebcbaefefc12f774aaaf957526a6e4725b8e7d81ff12796eebb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2100f7eead9ecebcbaefefc12f774aaaf957526a6e4725b8e7d81ff12796eebb","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/disk_count"]},
"group#0da3e1456b9514b9ed24012be0bd29d82f7dd3c21c9798c4d3c03930a1719703":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0da3e1456b9514b9ed24012be0bd29d82f7dd3c21c9798c4d3c03930a1719703","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/memory"]},
"group#fae7aa5f6a1a64228fec460c61b0133b8ded4684c93a9a30a4765c03a481374b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_779","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":770,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"fae7aa5f6a1a64228fec460c61b0133b8ded4684c93a9a30a4765c03a481374b","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/properties/observed_at"]},
"group#bcc3875744c75812f99ccfe6bd754c7aa4fb7b5e4a8dff4ed2cf584117d06286":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcc3875744c75812f99ccfe6bd754c7aa4fb7b5e4a8dff4ed2cf584117d06286","unstructured":"yes","targets":["method_input:list_devices#/methods/list_devices/args"]},
"group#ef0916b5d056ec0277f5618cd32db697d4ab1501917049746388dfec7ec3be81":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ef0916b5d056ec0277f5618cd32db697d4ab1501917049746388dfec7ec3be81","unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns"]},
"group#3e6b6b91de95c0b96531953e759599b57aa44bba4fcb63e30209b3a62ece9962":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_1827","chunk_sha256":"e0b5c1f2b2a83bd4d253601c64ad3c1d274a62e1402ba18c6bc69aaf82938dca","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3e6b6b91de95c0b96531953e759599b57aa44bba4fcb63e30209b3a62ece9962","unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/devices"]},
"group#6b68ce8fde38562be6dc67b144f91bf75a26a9faffdd99789e38ed2959b4919f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b68ce8fde38562be6dc67b144f91bf75a26a9faffdd99789e38ed2959b4919f","unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/devices/items"]},
"group#8ff547c2b8bc633497410533e32338abef9318d0718f459f6b3b89b1f8407092":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8ff547c2b8bc633497410533e32338abef9318d0718f459f6b3b89b1f8407092","unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/observed_at"]},
"group#18982e8c15c83c22a2fbc092e7446791b45c47e54af10d993244d1a8422f93af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18982e8c15c83c22a2fbc092e7446791b45c47e54af10d993244d1a8422f93af","unstructured":"yes","targets":["method_input:refresh_inventory#/methods/refresh_inventory/args"]},
"group#f81af2770b6f29309ae24b51278ed6ccc65ad30c72c1e34016aa7856d953d06c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f81af2770b6f29309ae24b51278ed6ccc65ad30c72c1e34016aa7856d953d06c","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns"]},
"group#5887f8612854b4e31acc8da495bfda040b99e5d9bc6d52e35927a5b14989eb3b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"5887f8612854b4e31acc8da495bfda040b99e5d9bc6d52e35927a5b14989eb3b","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState"]},
"group#692da3970764bec0792f832c93f631685bea09b624f1e2833590d16891a62d40":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"692da3970764bec0792f832c93f631685bea09b624f1e2833590d16891a62d40","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/disks/items","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/disks/items"]},
"group#08b8d2f1788d74508455570eefd2aecd480453594817f4d6efb730d9ea6ce894":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"08b8d2f1788d74508455570eefd2aecd480453594817f4d6efb730d9ea6ce894","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/disposition"]},
"group#0402f5e037f5971f39180f60eeac8cd6aa1c135748964161959b39faefb7de96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0402f5e037f5971f39180f60eeac8cd6aa1c135748964161959b39faefb7de96","unstructured":"unresolved","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/inventory"]},
"group#4f98a226d255dc64a0e6be395ce6ec68e03f0531736a5d2136073ffdf104b239":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4f98a226d255dc64a0e6be395ce6ec68e03f0531736a5d2136073ffdf104b239","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/observed_at"]},
"group#67b6304e117e6221d5109d14843c43787f49853ed215ba6039f725a78dcb5f57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67b6304e117e6221d5109d14843c43787f49853ed215ba6039f725a78dcb5f57","unstructured":"yes","targets":["method_input:scan_hardware#/methods/scan_hardware/args"]},
"group#70ca87fb31a5ab8898d718d543ed4e635c8424312add16f2818509e6239c16c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70ca87fb31a5ab8898d718d543ed4e635c8424312add16f2818509e6239c16c8","unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns"]},
"group#46edfbb67f74f287df14298e80f96dd3b8450161df0b7a41a7da37b651acae6b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"46edfbb67f74f287df14298e80f96dd3b8450161df0b7a41a7da37b651acae6b","unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/disposition"]},
"group#99dfde6f7978d2d47275f4abf17d45a042a344e2db46dfdb10aa3dd47b772d12":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da35d48538d90cd7c9e7716b_structured-v3_541","chunk_sha256":"2a74c8c668239cc9c271a0aba7c768b34f52a6a398f242a18467ce56d715200a","source_sha256":"0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json","version_id":"ver_da35d48538d90cd7c9e7716b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"99dfde6f7978d2d47275f4abf17d45a042a344e2db46dfdb10aa3dd47b772d12","unstructured":"unresolved","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/inventory"]},
"group#5f7ed48ee71591273e529b6e8ec8be14ae3c5302f7b73b62cedd8a6c1653282a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_779","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":740,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"5f7ed48ee71591273e529b6e8ec8be14ae3c5302f7b73b62cedd8a6c1653282a","unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/observed_at"]}
}"####,
    }
}
// End source-owned Jev field context.
