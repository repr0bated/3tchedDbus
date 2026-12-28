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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_1","chunk_sha256":"063ae88f4f6f3ca8959a07a0a9d33e6dce7d8e847d12e9e7a21aa8093d7aa0c8","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a5d2466ccd1fdeab0c6d46ccec1eac46fe53d9756e3d586780d78b2f1f81a060","st":[65,990,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// CPU information.
    #[serde(default)]
    #[schemars(
        description = "CPU information",
        extend("x-oscal-subid" = "exp.service.hardware.cpu.render@v1")
    )]
    pub cpu: CpuInfo,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e5ee54e1b770a7ff6980e5fea09bc699f05887c49a253d7ca2b5d70e0ecb27c","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Memory information.
    #[serde(default)]
    #[schemars(
        description = "Memory information",
        extend("x-oscal-subid" = "exp.service.hardware.memory.render@v1")
    )]
    pub memory: MemoryInfo,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_e0d058bb9840d4b4c6e4b1a4_structured-v2_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e0d058bb9840d4b4c6e4b1a4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"37e41064d76ecbe2a9a00b92daea5e87222dfc1d664373e28231f67f25cdbfb5","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Disk inventory.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"700f8358a5a295a8ad9c3189a8076f5a073956186f035a19112788b8bdf4508c","st":[66,750,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// CPU model name.
    #[schemars(
        description = "CPU model name",
        example = &"AMD Ryzen 9 7950X",
        extend("x-oscal-subid" = "exp.service.hardware.cpu.model.declare@v1")
    )]
    pub model: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b24421ceeaf3af65a3ca63eab06370386512c512e08c05d3e7fdb1a07e954a16","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Number of CPU cores.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3550adf056b0296c351d776fb7f3a0869675833cdc99d929e3082e0cf9d9a928","st":[62,490,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Total memory in kilobytes.
    #[schemars(
        description = "Total memory in kilobytes",
        example = 33554432,
        extend("x-oscal-subid" = "exp.service.hardware.memory.total-kb.declare@v1")
    )]
    pub total_kb: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fd3e967b329cf8cbe19c24924501073fc38e9a068f890e3e5931f614ee75bbc5","st":[36,570,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Available memory in kilobytes.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b774774d55a6e3b2d6971720fe15a4a4df607d2b2cd82a427e8af6acf6d0399d","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Disk device name.
    #[schemars(
        description = "Disk device name",
        example = &"nvme0n1",
        extend("x-oscal-subid" = "exp.service.hardware.disk.name.declare@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d84220c7db2bffdc00992b4b246989bf58275dd54f39070efded44e1f702e27c","st":[62,950,3],"unstructured":"no","semantic_type_hint":"size"} */ /// Capacity of the mounted filesystem in bytes.
    #[schemars(
        description = "Mounted filesystem capacity in bytes",
        example = 1000204886016_i64,
        extend("x-oscal-subid" = "exp.service.hardware.disk.capacity-bytes.declare@v1")
    )]
    pub capacity_bytes: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4c87ebd3a093d4eed9f306f1d0ffe8230603d4b54321e4996588ea8b1e6082b1","st":[62,890,3],"unstructured":"no","semantic_type_hint":"size"} */ /// Currently available space on the mounted filesystem in bytes.
    pub available_bytes: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cfd6609eb76f42eb1a5fda4951d59f3658342282920902fe5ded765c7d82d89","st":[22,1000,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Mount point, if any.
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
"group#a5d2466ccd1fdeab0c6d46ccec1eac46fe53d9756e3d586780d78b2f1f81a060":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_1","chunk_sha256":"063ae88f4f6f3ca8959a07a0a9d33e6dce7d8e847d12e9e7a21aa8093d7aa0c8","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a5d2466ccd1fdeab0c6d46ccec1eac46fe53d9756e3d586780d78b2f1f81a060","st":[65,990,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/cpu","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/cpu","state#/fields/cpu"]},
"group#5e5ee54e1b770a7ff6980e5fea09bc699f05887c49a253d7ca2b5d70e0ecb27c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e5ee54e1b770a7ff6980e5fea09bc699f05887c49a253d7ca2b5d70e0ecb27c","st":[65,1000,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/memory","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/memory","state#/fields/memory"]},
"group#37e41064d76ecbe2a9a00b92daea5e87222dfc1d664373e28231f67f25cdbfb5":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_e0d058bb9840d4b4c6e4b1a4_structured-v2_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e0d058bb9840d4b4c6e4b1a4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"37e41064d76ecbe2a9a00b92daea5e87222dfc1d664373e28231f67f25cdbfb5","st":[3,970,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/disks","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/disks","state#/fields/disks"]},
"group#700f8358a5a295a8ad9c3189a8076f5a073956186f035a19112788b8bdf4508c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"700f8358a5a295a8ad9c3189a8076f5a073956186f035a19112788b8bdf4508c","st":[66,750,3],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo/properties/model","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo/properties/model","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo/properties/model","state#/fields/cpu/field_type/object/model"]},
"group#b24421ceeaf3af65a3ca63eab06370386512c512e08c05d3e7fdb1a07e954a16":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b24421ceeaf3af65a3ca63eab06370386512c512e08c05d3e7fdb1a07e954a16","st":[8,1000,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo/properties/cores","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo/properties/cores","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo/properties/cores","state#/fields/cpu/field_type/object/cores"]},
"group#3550adf056b0296c351d776fb7f3a0869675833cdc99d929e3082e0cf9d9a928":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3550adf056b0296c351d776fb7f3a0869675833cdc99d929e3082e0cf9d9a928","st":[62,490,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo/properties/total_kb","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo/properties/total_kb","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo/properties/total_kb","state#/fields/memory/field_type/object/total_kb"]},
"group#fd3e967b329cf8cbe19c24924501073fc38e9a068f890e3e5931f614ee75bbc5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fd3e967b329cf8cbe19c24924501073fc38e9a068f890e3e5931f614ee75bbc5","st":[36,570,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo/properties/available_kb","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo/properties/available_kb","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo/properties/available_kb","state#/fields/memory/field_type/object/available_kb"]},
"group#b774774d55a6e3b2d6971720fe15a4a4df607d2b2cd82a427e8af6acf6d0399d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b774774d55a6e3b2d6971720fe15a4a4df607d2b2cd82a427e8af6acf6d0399d","st":[57,940,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/name","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/name","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/name","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/name","state#/fields/disks/field_type/array/object/name"]},
"group#d84220c7db2bffdc00992b4b246989bf58275dd54f39070efded44e1f702e27c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d84220c7db2bffdc00992b4b246989bf58275dd54f39070efded44e1f702e27c","st":[62,950,3],"unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/capacity_bytes"]},
"group#4c87ebd3a093d4eed9f306f1d0ffe8230603d4b54321e4996588ea8b1e6082b1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4c87ebd3a093d4eed9f306f1d0ffe8230603d4b54321e4996588ea8b1e6082b1","st":[62,890,3],"unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/available_bytes","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/available_bytes","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/available_bytes","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/available_bytes","state#/fields/disks/field_type/array/object/available_bytes"]},
"group#8cfd6609eb76f42eb1a5fda4951d59f3658342282920902fe5ded765c7d82d89":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cfd6609eb76f42eb1a5fda4951d59f3658342282920902fe5ded765c7d82d89","st":[22,1000,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/mountpoint","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/mountpoint","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/mountpoint","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/mountpoint","state#/fields/disks/field_type/array/object/mountpoint"]},
"group#3ceb1cfaf5444e90d6c8dea7cb69763fdc96a1820cc7974dfe21b8b9885822b5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ceb1cfaf5444e90d6c8dea7cb69763fdc96a1820cc7974dfe21b8b9885822b5","st":[65,950,3],"unstructured":"yes","targets":["state#/fields/disks/field_type/array"]},
"group#1f7d5b4a94994d417be963811a0447b5c822149c378aabe2dbb9745bb9fbe590":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f7d5b4a94994d417be963811a0447b5c822149c378aabe2dbb9745bb9fbe590","st":[62,960,3],"unstructured":"no","targets":["state#/fields/disks/field_type/array/object/capacity_bytes"]},
"group#d49832955c56f8175cf1f116e3ba3ddd8791ac6668bbe7232261406422975954":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d49832955c56f8175cf1f116e3ba3ddd8791ac6668bbe7232261406422975954","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_device#/methods/get_device/args"]},
"group#653f8aefee6fc7a48c20302a2affee57cd15e4d2533461407f246b20f1ad1b7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"653f8aefee6fc7a48c20302a2affee57cd15e4d2533461407f246b20f1ad1b7e","st":[57,710,3],"unstructured":"yes","targets":["method_input:get_device#/methods/get_device/args/properties/name"]},
"group#af8c44a36f9a39d8101232cdf3feb87808282d30d647603b22eeb3f2f20152eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af8c44a36f9a39d8101232cdf3feb87808282d30d647603b22eeb3f2f20152eb","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns"]},
"group#5d4f27f483c872e341c1cb809f7362b175410f13a462b43e98044abbcfe1da9e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5d4f27f483c872e341c1cb809f7362b175410f13a462b43e98044abbcfe1da9e","st":[65,1000,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo"]},
"group#d55b2b92081686c39a7fccd32c31c0301489b1a75c4c960b19f8a4659bd15fe5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d55b2b92081686c39a7fccd32c31c0301489b1a75c4c960b19f8a4659bd15fe5","st":[65,970,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/device"]},
"group#93610b963839cc6325849c0816560e9ba4453a9defa8744876b92332e6ca402d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93610b963839cc6325849c0816560e9ba4453a9defa8744876b92332e6ca402d","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/device/anyOf/0"]},
"group#7e434c6b76389c4ee132f5753bd03dd48d2c45589698c8644a5f9d61b347712b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e434c6b76389c4ee132f5753bd03dd48d2c45589698c8644a5f9d61b347712b","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/properties/device/anyOf/1"]},
"group#7504ed867638411488fce7e571649a3876e5c8b0e1b68653336dbc4cae9b8ed8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7504ed867638411488fce7e571649a3876e5c8b0e1b68653336dbc4cae9b8ed8","st":[68,910,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/observed_at"]},
"group#1fd95aed917ab50106f4a2d22204977e501db40419aa724fedb596488f8ebe20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1fd95aed917ab50106f4a2d22204977e501db40419aa724fedb596488f8ebe20","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#65e44cc62853cd022129c62e3d84db73b6b5158c508a3f5b8872877106a055b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65e44cc62853cd022129c62e3d84db73b6b5158c508a3f5b8872877106a055b1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#a35e3c45bc1ca509bfa40138df4ab7a653decb4b24864ff457c54539ad151e8e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a35e3c45bc1ca509bfa40138df4ab7a653decb4b24864ff457c54539ad151e8e","st":[65,990,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo"]},
"group#9278a661239a38f883af9e134970de3c1f2c66437f02a6d673bd5a5e47c36092":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9278a661239a38f883af9e134970de3c1f2c66437f02a6d673bd5a5e47c36092","st":[65,990,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo"]},
"group#e720071f21fb41882a56a299162814e5f08cc35b19f69552a432bb553757abd1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e720071f21fb41882a56a299162814e5f08cc35b19f69552a432bb553757abd1","st":[65,770,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/cpu"]},
"group#30069ab9b22010adfdcdfc8040d659072c0acd38d63bf7db833481385dbbbd71":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"30069ab9b22010adfdcdfc8040d659072c0acd38d63bf7db833481385dbbbd71","st":[8,990,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/disk_count"]},
"group#6b17d893f6de9e6f7f90595a63586f87e719cc66a0bdf55d18e0faad73e65e03":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b17d893f6de9e6f7f90595a63586f87e719cc66a0bdf55d18e0faad73e65e03","st":[65,710,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/memory"]},
"group#d1902c4799d6666b582b92f10b03b69f5f829a2b8594aca79a1b763021087f90":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_779","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":770,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d1902c4799d6666b582b92f10b03b69f5f829a2b8594aca79a1b763021087f90","st":[68,930,3],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/properties/observed_at"]},
"group#510dfc9912b650e428061c0f263db83b7e3bbbcafd75e9c01abf1bf48c1543b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"510dfc9912b650e428061c0f263db83b7e3bbbcafd75e9c01abf1bf48c1543b7","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_devices#/methods/list_devices/args"]},
"group#68a105e8aa040e05b43816c9871dc15490fa41cc591b802b9f2fef68b3296f2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"68a105e8aa040e05b43816c9871dc15490fa41cc591b802b9f2fef68b3296f2f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns"]},
"group#f4ae46c3261c3c666898bf5aa8ce9691f526cc08f1418dc2833ccfa5e8a7d369":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_1827","chunk_sha256":"e0b5c1f2b2a83bd4d253601c64ad3c1d274a62e1402ba18c6bc69aaf82938dca","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f4ae46c3261c3c666898bf5aa8ce9691f526cc08f1418dc2833ccfa5e8a7d369","st":[3,940,3],"unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/devices"]},
"group#965758c600f051bd69792dd2cc07aaeb666c077cc691aa0e93b6b44898667ef4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"965758c600f051bd69792dd2cc07aaeb666c077cc691aa0e93b6b44898667ef4","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/devices/items"]},
"group#a2bda5043cb1cec70422a22be6a1333b97bf63185277be2f77d063f38666bbfb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a2bda5043cb1cec70422a22be6a1333b97bf63185277be2f77d063f38666bbfb","st":[68,900,3],"unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/observed_at"]},
"group#2db5434a5419b0dadafff794335229538c8f99d7aa2488544f5cbb957284f0d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2db5434a5419b0dadafff794335229538c8f99d7aa2488544f5cbb957284f0d3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:refresh_inventory#/methods/refresh_inventory/args"]},
"group#61e13ec311ab5c92eb8a8ec61bd6a61e1ab486a648b8940f64ec652f4f72fe83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61e13ec311ab5c92eb8a8ec61bd6a61e1ab486a648b8940f64ec652f4f72fe83","st":[65,1000,2],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns"]},
"group#009257324fea68afbbf74f15c818eadf991f0af9ae384591a2cb1ac211da9b24":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"009257324fea68afbbf74f15c818eadf991f0af9ae384591a2cb1ac211da9b24","st":[65,1000,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState"]},
"group#44dcae348453c561dd98f3372e9ffb35038ec4df2119961b2571708abf65a3f1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44dcae348453c561dd98f3372e9ffb35038ec4df2119961b2571708abf65a3f1","st":[59,1000,2],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/disks/items","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/disks/items"]},
"group#81ae1c347017c631051da31f47e21115c15b244866b15b48f647f97f7ce29fcb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"81ae1c347017c631051da31f47e21115c15b244866b15b48f647f97f7ce29fcb","st":[64,850,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/disposition"]},
"group#8c42651847fe120e38b0c54a6062d2cfef4300094c77ea9872b9f0af77206a0f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c42651847fe120e38b0c54a6062d2cfef4300094c77ea9872b9f0af77206a0f","st":[59,540,3],"unstructured":"unresolved","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/inventory"]},
"group#d31ba688f79365ba5d93e56c9be8c42b6d90d35bd4b121f4e00b90613ce523ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d31ba688f79365ba5d93e56c9be8c42b6d90d35bd4b121f4e00b90613ce523ee","st":[68,900,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/observed_at"]},
"group#37322f571fdcfee5d929a97e2cbe7d61a18deb65707f3e4aae8d004501542b0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37322f571fdcfee5d929a97e2cbe7d61a18deb65707f3e4aae8d004501542b0c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:scan_hardware#/methods/scan_hardware/args"]},
"group#670963c772a0e3af0f0a5871512cee13168d421019692b8794d0322f2bd26c96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"670963c772a0e3af0f0a5871512cee13168d421019692b8794d0322f2bd26c96","st":[65,1000,2],"unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns"]},
"group#34881c605985ffc3be9e4ea11bc576a9634500010323d2bdf235da503cac08de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"34881c605985ffc3be9e4ea11bc576a9634500010323d2bdf235da503cac08de","st":[64,840,3],"unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/disposition"]},
"group#b38e418fb6564c97167a1fe6331b652d2d26cbd709c79fa89c3ed647b0c72fd1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da35d48538d90cd7c9e7716b_structured-v3_541","chunk_sha256":"2a74c8c668239cc9c271a0aba7c768b34f52a6a398f242a18467ce56d715200a","source_sha256":"0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json","version_id":"ver_da35d48538d90cd7c9e7716b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"b38e418fb6564c97167a1fe6331b652d2d26cbd709c79fa89c3ed647b0c72fd1","st":[59,650,3],"unstructured":"unresolved","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/inventory"]},
"group#25eb87a3c6012b18c48fe7dcfded517d2ac95fc2d0c727bea44dfc99ade0ab0e":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_779","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":740,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"25eb87a3c6012b18c48fe7dcfded517d2ac95fc2d0c727bea44dfc99ade0ab0e","st":[68,860,3],"unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/observed_at"]}
}"####,
    }
}
// End source-owned Jev field context.
