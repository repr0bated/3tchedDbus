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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_1","chunk_sha256":"063ae88f4f6f3ca8959a07a0a9d33e6dce7d8e847d12e9e7a21aa8093d7aa0c8","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"48990761244ddcbd9dccd43808e5b6766da30a962fbbfc7832fa5c0131511f81","unstructured":"yes"} */ /// CPU information.
    #[serde(default)]
    #[schemars(
        description = "CPU information",
        extend("x-oscal-subid" = "exp.service.hardware.cpu.render@v1")
    )]
    pub cpu: CpuInfo,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a13160f7dbf78fd19dafe1d582f8ab8f40d2a39e2ef8136a8f3ec261b6779158","unstructured":"yes"} */ /// Memory information.
    #[serde(default)]
    #[schemars(
        description = "Memory information",
        extend("x-oscal-subid" = "exp.service.hardware.memory.render@v1")
    )]
    pub memory: MemoryInfo,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_e0d058bb9840d4b4c6e4b1a4_structured-v2_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e0d058bb9840d4b4c6e4b1a4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1ce87f4200da55d61bcea36b07ea95daa2bdfa6957979f4cd318acf369bc62f1","unstructured":"yes"} */ /// Disk inventory.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56fa2d988677943a909ac0aaf672c2c32c61648b4e0948426c652a6413396dd3","unstructured":"yes"} */ /// CPU model name.
    #[schemars(
        description = "CPU model name",
        example = &"AMD Ryzen 9 7950X",
        extend("x-oscal-subid" = "exp.service.hardware.cpu.model.declare@v1")
    )]
    pub model: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd18fbd4dbd3a236703ac68314af7e3c1bdc02081698c616129f219456ffc71d","unstructured":"no"} */ /// Number of CPU cores.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8626d20bf383f6abc3f9b5681fafc40041f88b01fb3c0a39f27a53d8d88bbadd","unstructured":"no"} */ /// Total memory in kilobytes.
    #[schemars(
        description = "Total memory in kilobytes",
        example = 33554432,
        extend("x-oscal-subid" = "exp.service.hardware.memory.total-kb.declare@v1")
    )]
    pub total_kb: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bbde12f4022db540849e162f228896b8c8d61ca86564d714c5af9466afae2b95","unstructured":"no"} */ /// Available memory in kilobytes.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7994fa4d9c16180efbc33d76a8b81720d2d0db7b4e0e175dfadec3ccb9ac080a","unstructured":"yes"} */ /// Disk device name.
    #[schemars(
        description = "Disk device name",
        example = &"nvme0n1",
        extend("x-oscal-subid" = "exp.service.hardware.disk.name.declare@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c299025207a887e28d073b6f1e4dcebb1e3859fe169d1266d7513f3a59a4791","unstructured":"no"} */ /// Capacity of the mounted filesystem in bytes.
    #[schemars(
        description = "Mounted filesystem capacity in bytes",
        example = 1000204886016_i64,
        extend("x-oscal-subid" = "exp.service.hardware.disk.capacity-bytes.declare@v1")
    )]
    pub capacity_bytes: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9438307f39ee056bc9c83ea4c13f65b3090aa28b3a076c138fda8933e081221f","unstructured":"no"} */ /// Currently available space on the mounted filesystem in bytes.
    pub available_bytes: u64,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b811b90dfe01734261450093234e163f0521ab69f10896f422bf6178921ef568","unstructured":"yes"} */ /// Mount point, if any.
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
"group#48990761244ddcbd9dccd43808e5b6766da30a962fbbfc7832fa5c0131511f81":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_1","chunk_sha256":"063ae88f4f6f3ca8959a07a0a9d33e6dce7d8e847d12e9e7a21aa8093d7aa0c8","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"48990761244ddcbd9dccd43808e5b6766da30a962fbbfc7832fa5c0131511f81","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/cpu","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/cpu","state#/fields/cpu"]},
"group#a13160f7dbf78fd19dafe1d582f8ab8f40d2a39e2ef8136a8f3ec261b6779158":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a13160f7dbf78fd19dafe1d582f8ab8f40d2a39e2ef8136a8f3ec261b6779158","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/memory","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/memory","state#/fields/memory"]},
"group#1ce87f4200da55d61bcea36b07ea95daa2bdfa6957979f4cd318acf369bc62f1":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_e0d058bb9840d4b4c6e4b1a4_structured-v2_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e0d058bb9840d4b4c6e4b1a4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1ce87f4200da55d61bcea36b07ea95daa2bdfa6957979f4cd318acf369bc62f1","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/disks","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/disks","state#/fields/disks"]},
"group#56fa2d988677943a909ac0aaf672c2c32c61648b4e0948426c652a6413396dd3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56fa2d988677943a909ac0aaf672c2c32c61648b4e0948426c652a6413396dd3","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo/properties/model","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo/properties/model","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo/properties/model","state#/fields/cpu/field_type/object/model"]},
"group#cd18fbd4dbd3a236703ac68314af7e3c1bdc02081698c616129f219456ffc71d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd18fbd4dbd3a236703ac68314af7e3c1bdc02081698c616129f219456ffc71d","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo/properties/cores","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo/properties/cores","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo/properties/cores","state#/fields/cpu/field_type/object/cores"]},
"group#8626d20bf383f6abc3f9b5681fafc40041f88b01fb3c0a39f27a53d8d88bbadd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8626d20bf383f6abc3f9b5681fafc40041f88b01fb3c0a39f27a53d8d88bbadd","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo/properties/total_kb","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo/properties/total_kb","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo/properties/total_kb","state#/fields/memory/field_type/object/total_kb"]},
"group#bbde12f4022db540849e162f228896b8c8d61ca86564d714c5af9466afae2b95":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bbde12f4022db540849e162f228896b8c8d61ca86564d714c5af9466afae2b95","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo/properties/available_kb","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo/properties/available_kb","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo/properties/available_kb","state#/fields/memory/field_type/object/available_kb"]},
"group#7994fa4d9c16180efbc33d76a8b81720d2d0db7b4e0e175dfadec3ccb9ac080a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7994fa4d9c16180efbc33d76a8b81720d2d0db7b4e0e175dfadec3ccb9ac080a","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/name","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/name","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/name","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/name","state#/fields/disks/field_type/array/object/name"]},
"group#9c299025207a887e28d073b6f1e4dcebb1e3859fe169d1266d7513f3a59a4791":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c299025207a887e28d073b6f1e4dcebb1e3859fe169d1266d7513f3a59a4791","unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/capacity_bytes","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/capacity_bytes"]},
"group#9438307f39ee056bc9c83ea4c13f65b3090aa28b3a076c138fda8933e081221f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9438307f39ee056bc9c83ea4c13f65b3090aa28b3a076c138fda8933e081221f","unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/available_bytes","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/available_bytes","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/available_bytes","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/available_bytes","state#/fields/disks/field_type/array/object/available_bytes"]},
"group#b811b90dfe01734261450093234e163f0521ab69f10896f422bf6178921ef568":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b811b90dfe01734261450093234e163f0521ab69f10896f422bf6178921ef568","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo/properties/mountpoint","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo/properties/mountpoint","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo/properties/mountpoint","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo/properties/mountpoint","state#/fields/disks/field_type/array/object/mountpoint"]},
"group#ce2d153d88811a9760588a86a141af1a513d01e5d58be9e9a9270adb2a65e07e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ce2d153d88811a9760588a86a141af1a513d01e5d58be9e9a9270adb2a65e07e","unstructured":"yes","targets":["state#/fields/disks/field_type/array"]},
"group#388f1ff5336aafb25abdf3e41a5f4894de3f323865e503593220cb27e8d22bd0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"388f1ff5336aafb25abdf3e41a5f4894de3f323865e503593220cb27e8d22bd0","unstructured":"no","targets":["state#/fields/disks/field_type/array/object/capacity_bytes"]},
"group#df7ef9b69dfd90be5adfbf840ca9067ac9c94048e16a2e9cad8a8f322311f1f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df7ef9b69dfd90be5adfbf840ca9067ac9c94048e16a2e9cad8a8f322311f1f6","unstructured":"yes","targets":["method_input:get_device#/methods/get_device/args"]},
"group#ba52e19a25ec7a55b90153781a479ab57d68c370719d9ea60f2d6002a6b16316":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ba52e19a25ec7a55b90153781a479ab57d68c370719d9ea60f2d6002a6b16316","unstructured":"yes","targets":["method_input:get_device#/methods/get_device/args/properties/name"]},
"group#4526486b2b25c53d77d97d8dd1761abfefe51502cfabadb1c8d7598d99acefc1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4526486b2b25c53d77d97d8dd1761abfefe51502cfabadb1c8d7598d99acefc1","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns"]},
"group#557dc4005f736ea4b827b194afb2828d57cf85dcf927585d6ab9b97150b51e81":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"557dc4005f736ea4b827b194afb2828d57cf85dcf927585d6ab9b97150b51e81","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/$defs/DiskInfo","method_result:list_devices#/methods/list_devices/returns/$defs/DiskInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/DiskInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/DiskInfo"]},
"group#3c031359e2765430eb2fffc920641c7ac66119830ec921e7b10fc472e3d1c30c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3c031359e2765430eb2fffc920641c7ac66119830ec921e7b10fc472e3d1c30c","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/device"]},
"group#f3d113eff4c68ae021e291ee9d80220c44fdf1deddfc57dd9982d4fe11e72e41":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3d113eff4c68ae021e291ee9d80220c44fdf1deddfc57dd9982d4fe11e72e41","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/device/anyOf/0"]},
"group#86afdf8cd40c0e648faaf63dcdf4c1af2782fff4b480b35650a27f2c31394e32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86afdf8cd40c0e648faaf63dcdf4c1af2782fff4b480b35650a27f2c31394e32","unstructured":"no","targets":["method_result:get_device#/methods/get_device/returns/properties/device/anyOf/1"]},
"group#4a752bb24c225f109833ff1c06d88624e5ee4c8e4d5565d3d14d2eab39ec5e77":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4a752bb24c225f109833ff1c06d88624e5ee4c8e4d5565d3d14d2eab39ec5e77","unstructured":"yes","targets":["method_result:get_device#/methods/get_device/returns/properties/observed_at"]},
"group#79ca8f9bb29f5e75441a95d7d4aa70c178d799250e6f77fb6f41013122d46306":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"79ca8f9bb29f5e75441a95d7d4aa70c178d799250e6f77fb6f41013122d46306","unstructured":"yes","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#d624e5a2f0a54f1d7c504dfee08d1a41603c9893db0ffb56e17d66d4366c6b94":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d624e5a2f0a54f1d7c504dfee08d1a41603c9893db0ffb56e17d66d4366c6b94","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#d344eb77b7f1a6672becb30249d839cdfb6ee0d731134b042cb813f459334ae2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d344eb77b7f1a6672becb30249d839cdfb6ee0d731134b042cb813f459334ae2","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/CpuInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/CpuInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/CpuInfo"]},
"group#5aa3c0f54b752646907d25b41dc04239a7ffe8b0d5a8d5573e257e1b2f9d9367":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5aa3c0f54b752646907d25b41dc04239a7ffe8b0d5a8d5573e257e1b2f9d9367","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/MemoryInfo","method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/MemoryInfo","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/MemoryInfo"]},
"group#c7bc7f425eeb62ea1017db81da3a55cdd7b7096074e4ed2dd1ebc74720a3ab7e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7bc7f425eeb62ea1017db81da3a55cdd7b7096074e4ed2dd1ebc74720a3ab7e","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/cpu"]},
"group#e879978b745ab1c9e1e7526f53e196fbdf7108ca797e4cc5b3e40b417bf9d8b2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e879978b745ab1c9e1e7526f53e196fbdf7108ca797e4cc5b3e40b417bf9d8b2","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/disk_count"]},
"group#3f392d9e98cba3cb8ac2dc88a36c5ecd4b45a8b32a099aa268d45be05f6f6de7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f392d9e98cba3cb8ac2dc88a36c5ecd4b45a8b32a099aa268d45be05f6f6de7","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/memory"]},
"group#f292c0628bd0d98d10be2ace7b17ee1c6dca72c853976fbd5fbdf95c2d214d6b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_779","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f292c0628bd0d98d10be2ace7b17ee1c6dca72c853976fbd5fbdf95c2d214d6b","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/properties/observed_at"]},
"group#349ecd6439ecd2b064a4825dd2408d540c2c8a5e68429a1b9b974589a02252e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"349ecd6439ecd2b064a4825dd2408d540c2c8a5e68429a1b9b974589a02252e0","unstructured":"yes","targets":["method_input:list_devices#/methods/list_devices/args"]},
"group#1e6eb111a468389f1f85752a282a1d8f886ebe9ada9d24b248432023719b3f48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1e6eb111a468389f1f85752a282a1d8f886ebe9ada9d24b248432023719b3f48","unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns"]},
"group#8ddb2db65371a438317084134d40875d6e425082a251fb7d2a08a3b77cf1ef52":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_1827","chunk_sha256":"e0b5c1f2b2a83bd4d253601c64ad3c1d274a62e1402ba18c6bc69aaf82938dca","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8ddb2db65371a438317084134d40875d6e425082a251fb7d2a08a3b77cf1ef52","unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/devices"]},
"group#69ad0e803c63e6e32e3dc9259b6aea0367cc2e31d63da4ae4dbe2b22284db6f5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69ad0e803c63e6e32e3dc9259b6aea0367cc2e31d63da4ae4dbe2b22284db6f5","unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/devices/items"]},
"group#005e598ab98f08ebb3dd46b0a63fe8770250d2bc9128efb19e2a924fbd0fe4e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"005e598ab98f08ebb3dd46b0a63fe8770250d2bc9128efb19e2a924fbd0fe4e2","unstructured":"yes","targets":["method_result:list_devices#/methods/list_devices/returns/properties/observed_at"]},
"group#0f4adc5e08b138831c596d698658f54344083c410dacffb07315078e537f54f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f4adc5e08b138831c596d698658f54344083c410dacffb07315078e537f54f1","unstructured":"yes","targets":["method_input:refresh_inventory#/methods/refresh_inventory/args"]},
"group#1d7716c2bdbc2f8134767a9995f12662aa47642978b80ff2008901e26b4ce445":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d7716c2bdbc2f8134767a9995f12662aa47642978b80ff2008901e26b4ce445","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns"]},
"group#c62e6cd5a752615e79c8e26e46f495bf227c38353cc9dd809f009e3e71761405":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_571","chunk_sha256":"68248fb6eb582b4a12582ab831eb39c92f8be86ffcdd617a3a2dbe9fea968c0d","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"c62e6cd5a752615e79c8e26e46f495bf227c38353cc9dd809f009e3e71761405","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState"]},
"group#74bf42ec5deb5f00bf6c9fad4954278864db8b808efab55cf4395df3ab291bdc":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74bf42ec5deb5f00bf6c9fad4954278864db8b808efab55cf4395df3ab291bdc","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/$defs/HardwareState/properties/disks/items","method_result:scan_hardware#/methods/scan_hardware/returns/$defs/HardwareState/properties/disks/items"]},
"group#d4578901a789ede6dab8330e7e92ae32366027acd2eb46b54a85ea8305f623af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d4578901a789ede6dab8330e7e92ae32366027acd2eb46b54a85ea8305f623af","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/disposition"]},
"group#3f7571697026617fc2dcaf6c6a93a87e56af8d7b5b04e0ba09dcb4a90f848a25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f7571697026617fc2dcaf6c6a93a87e56af8d7b5b04e0ba09dcb4a90f848a25","unstructured":"unresolved","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/inventory"]},
"group#1992d302e81281990d99b8f61753ad6d7fbdbd2859bb77632b5665e9ebad59f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"1992d302e81281990d99b8f61753ad6d7fbdbd2859bb77632b5665e9ebad59f4","unstructured":"yes","targets":["method_result:refresh_inventory#/methods/refresh_inventory/returns/properties/observed_at"]},
"group#2e181167aea1c667283add1c6d889c988cf6a63db78db172e242f0bbb463aaf3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e181167aea1c667283add1c6d889c988cf6a63db78db172e242f0bbb463aaf3","unstructured":"yes","targets":["method_input:scan_hardware#/methods/scan_hardware/args"]},
"group#d29cc4e402fe65d50734dc9779ee93aefc51bdcdb0a2c21461362b387a8d4531":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d29cc4e402fe65d50734dc9779ee93aefc51bdcdb0a2c21461362b387a8d4531","unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns"]},
"group#9768d14fe86472872f9bc5aee1fecf99bc1fb1d11c7a1925c025d12b2db24bc8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9768d14fe86472872f9bc5aee1fecf99bc1fb1d11c7a1925c025d12b2db24bc8","unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/disposition"]},
"group#7b03e826239ae57cc34466817fad7d0fabd54b11bf212b27d7098e82508ea718":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da35d48538d90cd7c9e7716b_structured-v3_541","chunk_sha256":"2a74c8c668239cc9c271a0aba7c768b34f52a6a398f242a18467ce56d715200a","source_sha256":"0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json","version_id":"ver_da35d48538d90cd7c9e7716b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"7b03e826239ae57cc34466817fad7d0fabd54b11bf212b27d7098e82508ea718","unstructured":"unresolved","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/inventory"]},
"group#b2b9f3771fb317047d171615ab7309e2ccc2c667e4235abee9a5d34645dd6fe6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_779","chunk_sha256":"edb04dc3c79eb6d557825505f77de27138dc3a524428c30fcdeb092b83575a68","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"b2b9f3771fb317047d171615ab7309e2ccc2c667e4235abee9a5d34645dd6fe6","unstructured":"yes","targets":["method_result:scan_hardware#/methods/scan_hardware/returns/properties/observed_at"]}
}"####,
    }
}
// End source-owned Jev field context.
