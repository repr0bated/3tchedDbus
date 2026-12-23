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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_1","chunk_sha256":"063ae88f4f6f3ca8959a07a0a9d33e6dce7d8e847d12e9e7a21aa8093d7aa0c8","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4e8fe85f860ebaeae8e2d8b396083da31de7d0094b3a9f623c944bef5d243ca2","st":[65,990,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// CPU information.
    #[serde(default)]
    #[schemars(
        description = "CPU information",
        extend("x-oscal-subid" = "exp.service.hardware.cpu.render@v1")
    )]
    pub cpu: CpuInfo,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1011d66adcf20400297589be5caa6bf1da677f0b22c436af461de1cbd3bc073","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Memory information.
    #[serde(default)]
    #[schemars(
        description = "Memory information",
        extend("x-oscal-subid" = "exp.service.hardware.memory.render@v1")
    )]
    pub memory: MemoryInfo,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_e0d058bb9840d4b4c6e4b1a4_structured-v2_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e0d058bb9840d4b4c6e4b1a4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a10cae5236295d37935e9133c2cd3d23636ca73a742ac46ad832742caaa8a518","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Disk inventory.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae36fc8f65604373e78be445f5c5d88850bd6c57d5b4e10b9de318f12dcebc96","st":[66,750,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// CPU model name.
    #[schemars(
        description = "CPU model name",
        example = &"AMD Ryzen 9 7950X",
        extend("x-oscal-subid" = "exp.service.hardware.cpu.model.declare@v1")
    )]
    pub model: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cde6fdcde0e5523724e964c8b8d1883587f99a0071ec029fb8fd40d408be8fa","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Number of CPU cores.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2a2d9208efc5c517fb8213bf6695ba6416f37068757052f7ac6ea8ea02a476a2","st":[62,490,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Total memory in kilobytes.
    #[schemars(
        description = "Total memory in kilobytes",
        example = 33554432,
        extend("x-oscal-subid" = "exp.service.hardware.memory.total-kb.declare@v1")
    )]
    pub total_kb: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1c3c0747c96d0f3b0a0c560c18cc0eac2388dacdfb1f5b58ca7496f00124b9e7","st":[36,570,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Available memory in kilobytes.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d3183678c51dd94169cfb742b4bddd9ff5b8ef75c97f1ec6e8372695c9e841e1","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Disk device name.
    #[schemars(
        description = "Disk device name",
        example = &"nvme0n1",
        extend("x-oscal-subid" = "exp.service.hardware.disk.name.declare@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a3dc76737d492de98b24fd9672736dd36099700162fc1a48a11e247fcda0074","st":[62,950,3],"unstructured":"no","semantic_type_hint":"size"} */ /// Capacity of the mounted filesystem in bytes.
    #[schemars(
        description = "Mounted filesystem capacity in bytes",
        example = 1000204886016_i64,
        extend("x-oscal-subid" = "exp.service.hardware.disk.capacity-bytes.declare@v1")
    )]
    pub capacity_bytes: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3d3d678cf411bcf11bb63a5d56f16ce620c04e6c5852466ff98160922ae9db4e","st":[62,890,3],"unstructured":"no","semantic_type_hint":"size"} */ /// Currently available space on the mounted filesystem in bytes.
    pub available_bytes: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18f373b9f7760d4ed579635901e2b0856c4140fa1afac04cb3146bc7646fe9c3","st":[22,1000,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Mount point, if any.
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
"group#4e8fe85f860ebaeae8e2d8b396083da31de7d0094b3a9f623c944bef5d243ca2":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_1","chunk_sha256":"063ae88f4f6f3ca8959a07a0a9d33e6dce7d8e847d12e9e7a21aa8093d7aa0c8","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4e8fe85f860ebaeae8e2d8b396083da31de7d0094b3a9f623c944bef5d243ca2","st":[65,990,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/cpu","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/cpu","state#/fields/cpu"]},
"group#e1011d66adcf20400297589be5caa6bf1da677f0b22c436af461de1cbd3bc073":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1011d66adcf20400297589be5caa6bf1da677f0b22c436af461de1cbd3bc073","st":[65,1000,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/memory","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/memory","state#/fields/memory"]},
"group#a10cae5236295d37935e9133c2cd3d23636ca73a742ac46ad832742caaa8a518":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_e0d058bb9840d4b4c6e4b1a4_structured-v2_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e0d058bb9840d4b4c6e4b1a4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a10cae5236295d37935e9133c2cd3d23636ca73a742ac46ad832742caaa8a518","st":[3,970,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/disks","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/disks","state#/fields/disks"]},
"group#ae36fc8f65604373e78be445f5c5d88850bd6c57d5b4e10b9de318f12dcebc96":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae36fc8f65604373e78be445f5c5d88850bd6c57d5b4e10b9de318f12dcebc96","st":[66,750,3],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo/properties/model","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo/properties/model","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo/properties/model","state#/fields/cpu/field_type/object/model"]},
"group#1cde6fdcde0e5523724e964c8b8d1883587f99a0071ec029fb8fd40d408be8fa":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cde6fdcde0e5523724e964c8b8d1883587f99a0071ec029fb8fd40d408be8fa","st":[8,1000,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo/properties/cores","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo/properties/cores","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo/properties/cores","state#/fields/cpu/field_type/object/cores"]},
"group#2a2d9208efc5c517fb8213bf6695ba6416f37068757052f7ac6ea8ea02a476a2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2a2d9208efc5c517fb8213bf6695ba6416f37068757052f7ac6ea8ea02a476a2","st":[62,490,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo/properties/total_kb","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo/properties/total_kb","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo/properties/total_kb","state#/fields/memory/field_type/object/total_kb"]},
"group#1c3c0747c96d0f3b0a0c560c18cc0eac2388dacdfb1f5b58ca7496f00124b9e7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1c3c0747c96d0f3b0a0c560c18cc0eac2388dacdfb1f5b58ca7496f00124b9e7","st":[36,570,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo/properties/available_kb","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo/properties/available_kb","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo/properties/available_kb","state#/fields/memory/field_type/object/available_kb"]},
"group#d3183678c51dd94169cfb742b4bddd9ff5b8ef75c97f1ec6e8372695c9e841e1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d3183678c51dd94169cfb742b4bddd9ff5b8ef75c97f1ec6e8372695c9e841e1","st":[57,940,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/name","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/name","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/name","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/name","state#/fields/disks/field_type/array/object/name"]},
"group#0a3dc76737d492de98b24fd9672736dd36099700162fc1a48a11e247fcda0074":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a3dc76737d492de98b24fd9672736dd36099700162fc1a48a11e247fcda0074","st":[62,950,3],"unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/capacity_bytes"]},
"group#3d3d678cf411bcf11bb63a5d56f16ce620c04e6c5852466ff98160922ae9db4e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3d3d678cf411bcf11bb63a5d56f16ce620c04e6c5852466ff98160922ae9db4e","st":[62,890,3],"unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/available_bytes","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/available_bytes","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/available_bytes","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/available_bytes","state#/fields/disks/field_type/array/object/available_bytes"]},
"group#18f373b9f7760d4ed579635901e2b0856c4140fa1afac04cb3146bc7646fe9c3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18f373b9f7760d4ed579635901e2b0856c4140fa1afac04cb3146bc7646fe9c3","st":[22,1000,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/mountpoint","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/mountpoint","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/mountpoint","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/mountpoint","state#/fields/disks/field_type/array/object/mountpoint"]},
"group#df803e7cdf4838534fb5f530f733a81b43378e9f87acc113a0e37bc119407de7":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df803e7cdf4838534fb5f530f733a81b43378e9f87acc113a0e37bc119407de7","st":[65,950,3],"unstructured":"yes","targets":["state#/fields/disks/field_type/array"]},
"group#4fa2bf4a3d5deccb031f05831583359c9c12e8309ac903e624cad631690c2beb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fa2bf4a3d5deccb031f05831583359c9c12e8309ac903e624cad631690c2beb","st":[62,960,3],"unstructured":"no","targets":["state#/fields/disks/field_type/array/object/capacity_bytes"]},
"group#475e7c7916e93ca573c8ed006e2f5610dc90974219d066eaaebf0a8094290672":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"475e7c7916e93ca573c8ed006e2f5610dc90974219d066eaaebf0a8094290672","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_device#/methods/get_device/args"]},
"group#5d78fcd1455e2eb4624e66a37a6510b55c36564df0a1d9763c2710fedfc970f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5d78fcd1455e2eb4624e66a37a6510b55c36564df0a1d9763c2710fedfc970f6","st":[57,710,3],"unstructured":"yes","targets":["method_input:get_device#/methods/get_device/args/properties/name"]},
"group#bb6188fc3bebc9e07b87807e9fabb641005a441dc056d2b7c63a348c93d49837":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bb6188fc3bebc9e07b87807e9fabb641005a441dc056d2b7c63a348c93d49837","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns"]},
"group#7f2f8cd6cdebcf63012af0a2f73b5c558c5e16e60d8c58504acfb2770de95c06":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f2f8cd6cdebcf63012af0a2f73b5c558c5e16e60d8c58504acfb2770de95c06","st":[65,1000,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo"]},
"group#0f4abdac71b3365d80d15173fe148ed5f0f2aaf3c3e65c819f0d2be30f13f30f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0f4abdac71b3365d80d15173fe148ed5f0f2aaf3c3e65c819f0d2be30f13f30f","st":[65,970,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/device"]},
"group#ec67db3d0a7bd9e10fa04be592cc25956ffdfa00baa8520d14a7c408771646ed":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec67db3d0a7bd9e10fa04be592cc25956ffdfa00baa8520d14a7c408771646ed","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/device/anyOf/0"]},
"group#858bc3bf3be0321417ccc74426a2f1d336f58c53b623f861d597c8068ae309eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"858bc3bf3be0321417ccc74426a2f1d336f58c53b623f861d597c8068ae309eb","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/properties/device/anyOf/1"]},
"group#7960393d05a05496e497bbe1aa919617d91b92ca87c35440d0b2169831884f42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7960393d05a05496e497bbe1aa919617d91b92ca87c35440d0b2169831884f42","st":[68,910,3],"unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/observed_at"]},
"group#2d8553710c755187e3e27a72d376ac82cb0a162fcd90ae071de866c8e25a9465":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d8553710c755187e3e27a72d376ac82cb0a162fcd90ae071de866c8e25a9465","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#32136cc3db6a74fd9c5eba67adacd1ca2c69847a1c9931358267fecb8c39849a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"32136cc3db6a74fd9c5eba67adacd1ca2c69847a1c9931358267fecb8c39849a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#52561ba2dd12dacb4271277a8c06fcf1be3a7354f2443e2c45768d516309b6b3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52561ba2dd12dacb4271277a8c06fcf1be3a7354f2443e2c45768d516309b6b3","st":[65,990,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo"]},
"group#552bc266d193a4ca7a76231009aa04a34f658238e880b94edb7ac817aa55eeb7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"552bc266d193a4ca7a76231009aa04a34f658238e880b94edb7ac817aa55eeb7","st":[65,990,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo"]},
"group#23c2b0c23382366dd8ff1d1fedf53d43e5ee71482b3ce187cde6c01d6834e0d5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23c2b0c23382366dd8ff1d1fedf53d43e5ee71482b3ce187cde6c01d6834e0d5","st":[65,770,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/cpu"]},
"group#91cb42a1cc93839b9d1f2bdd2aaea1b9b9ac06be5f0534246a676fabad759ed2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"91cb42a1cc93839b9d1f2bdd2aaea1b9b9ac06be5f0534246a676fabad759ed2","st":[8,990,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/disk_count"]},
"group#d1306d23a7b7f28be66bf2991a313da3a2e5533dd95aada223802911e09c0ef6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1306d23a7b7f28be66bf2991a313da3a2e5533dd95aada223802911e09c0ef6","st":[65,710,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/memory"]},
"group#f19c0b9873bacfa74291c3d15c348d81a59df7de696463c081d4106dfc052678":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_779","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":770,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f19c0b9873bacfa74291c3d15c348d81a59df7de696463c081d4106dfc052678","st":[68,930,3],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/properties/observed_at"]},
"group#3eef46a6ca0238c26dfb2e64776c6f66af3762c081134c13e4b2a8e39cedbfe6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3eef46a6ca0238c26dfb2e64776c6f66af3762c081134c13e4b2a8e39cedbfe6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_devices#/methods/list_devices/args"]},
"group#3ccdd64263de2ecdf99e1b1fc3282d51da156c788ef4331b3a06184344813137":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ccdd64263de2ecdf99e1b1fc3282d51da156c788ef4331b3a06184344813137","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns"]},
"group#9a7e9891f3aef61d7064458d68533f73309c6124fc090034b845572f8b56cb05":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_1827","chunk_sha256":"e0b5c1f2b2a83bd4d253601c64ad3c1d274a62e1402ba18c6bc69aaf82938dca","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9a7e9891f3aef61d7064458d68533f73309c6124fc090034b845572f8b56cb05","st":[3,940,3],"unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/devices"]},
"group#451cef39a0f46e4ddd61169a20da8075fb4ac4179a87efa5413208b536d63d6a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"451cef39a0f46e4ddd61169a20da8075fb4ac4179a87efa5413208b536d63d6a","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/devices/items"]},
"group#b63254e7473fd65585e82bf3f641fc1b3cbe88174e5c0378d55cce0cffad621d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b63254e7473fd65585e82bf3f641fc1b3cbe88174e5c0378d55cce0cffad621d","st":[68,900,3],"unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/observed_at"]},
"group#ac9c26d31d9286af8b97faee131233bf7a9257b4af976b96848cb15ead0299a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac9c26d31d9286af8b97faee131233bf7a9257b4af976b96848cb15ead0299a7","st":[65,1000,2],"unstructured":"yes","targets":["method_input:refresh_inventory#/methods/refresh_inventory/args"]},
"group#f43619fb717fd01861a6afece4340fc673368ace3cb503eb88e63de29c6f3078":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f43619fb717fd01861a6afece4340fc673368ace3cb503eb88e63de29c6f3078","st":[65,1000,2],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns"]},
"group#13c23433d686215a42eee08dae7e8072ff021eda4524c34aa8e33f14ea09ff20":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"13c23433d686215a42eee08dae7e8072ff021eda4524c34aa8e33f14ea09ff20","st":[65,1000,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState"]},
"group#e393cb5045365a6f3863afbd1423cbc8d830b8fdb2cc2ce4eda7608eab02af74":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e393cb5045365a6f3863afbd1423cbc8d830b8fdb2cc2ce4eda7608eab02af74","st":[59,1000,2],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/disks/items","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/disks/items"]},
"group#f00f12828b20118f5ef5247e4de31836eddf3a1f9a5de51b1b4a5f8ccd31d5c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f00f12828b20118f5ef5247e4de31836eddf3a1f9a5de51b1b4a5f8ccd31d5c4","st":[64,850,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/disposition"]},
"group#cf648a9f03eb3e315e112e5fcd51b0107ae22756f2a1ab3a29d207f246ab1ef1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf648a9f03eb3e315e112e5fcd51b0107ae22756f2a1ab3a29d207f246ab1ef1","st":[59,540,3],"unstructured":"unresolved","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/inventory"]},
"group#c89f3904d04f5aec6734ebdebcfe88fa811aab70d04511e802408c50daae7b5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c89f3904d04f5aec6734ebdebcfe88fa811aab70d04511e802408c50daae7b5a","st":[68,900,3],"unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/observed_at"]},
"group#c269ad746c910594b26013cb86a8abb3cb66be728f8a4eb29d2bf9cdc9c3ea41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c269ad746c910594b26013cb86a8abb3cb66be728f8a4eb29d2bf9cdc9c3ea41","st":[65,1000,2],"unstructured":"yes","targets":["method_input:scan_hardware#/methods/scan_hardware/args"]},
"group#66e3b3d5483890c839d0dc400c6991e926776b6e4d2e4c9aba5c0acc3ab2b87a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"66e3b3d5483890c839d0dc400c6991e926776b6e4d2e4c9aba5c0acc3ab2b87a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns"]},
"group#50cf160a488ec67f965ad2b39e556c8f0d9327e031c98b6f8962e8562d907a48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"50cf160a488ec67f965ad2b39e556c8f0d9327e031c98b6f8962e8562d907a48","st":[64,840,3],"unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/disposition"]},
"group#70e1f705a0ed4b347ddd15c8da8cd88c0d5c12bcdc7f4f6abd507e5a46e2e922":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da35d48538d90cd7c9e7716b_structured-v3_541","chunk_sha256":"2a74c8c668239cc9c271a0aba7c768b34f52a6a398f242a18467ce56d715200a","source_sha256":"0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json","version_id":"ver_da35d48538d90cd7c9e7716b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"70e1f705a0ed4b347ddd15c8da8cd88c0d5c12bcdc7f4f6abd507e5a46e2e922","st":[59,650,3],"unstructured":"unresolved","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/inventory"]},
"group#95fa60720fcc645cc482c7897f8abe8c150cab86deb125d862d34deffafe201e":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_779","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":740,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"95fa60720fcc645cc482c7897f8abe8c150cab86deb125d862d34deffafe201e","st":[68,860,3],"unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/observed_at"]}
}"####,
    }
}
// End source-owned Jev field context.
