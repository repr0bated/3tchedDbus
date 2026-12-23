//! Read-only PCI inventory backed by libudev.
//!
//! Kernel PCI identity fields are udev sysattrs. Human-readable hardware
//! database names are udev properties and remain optional.

use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::ffi::OsStr;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.hardware.pci.inventory@v2"))]
pub struct PciState {
    pub provider: String,
    pub mutation_supported: bool,
}

impl Default for PciState {
    fn default() -> Self {
        Self {
            provider: "libudev".into(),
            mutation_supported: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnumerateDevicesInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c6ef976adba4953c3439e9dfbe2f8107e445d60e1697f7815f73e611e40c203","unstructured":"unresolved"} */ /// Four hexadecimal digits, without the sysfs `0x` prefix.
    #[serde(default)]
    pub vendor_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7685164085f43fe7ee930c0845f3e026edb9bc926497e2d2f212a58cb58ad6a","unstructured":"unresolved"} */ /// Six hexadecimal digits, without the sysfs `0x` prefix.
    #[serde(default)]
    pub class_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDeviceInfoInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98ffc80af6dda67881b24498155479eaa14bebf7d9c4bd5675feb50686839d03","unstructured":"yes"} */ /// Canonical domain:bus:slot.function PCI address, for example 0000:00:1f.6.
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PciDeviceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97691704ecc809cb295196535f51cacb3c8f847620ed240b5fdf3faa3352c21f","unstructured":"yes"} */ pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"578c620f97c88dd6af5df4df83a9cc9012f53f91cc5d3f4e6a3875d4c5a1e387","unstructured":"yes"} */ pub vendor_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"232fbdad852ee5cb8cca01a2f14140d3f752d101c66b398b60b7096747b9e0c2","unstructured":"yes"} */ pub device_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9dea36ae3866ab15efa7fcd94c4d043d9ba5f8dd606dca886b71ba3c6bafb558","unstructured":"yes"} */ pub class_code: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2f9d2b1e66da857c5c4925166ad96637a29e9f3da61460f66198a9b05fdf1817","unstructured":"yes"} */ pub subsystem_vendor_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6168a46587d2262469634368d9242d2b902deb341801bb1be33145b7117fef0b","unstructured":"yes"} */ pub subsystem_device_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"707b5e781adc6c74d3b67c8f572bd4196223ced419dbde21efda3892b025a82e","unstructured":"yes"} */ pub revision: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c3f429fd671d907848f1338c8d41d73a0a1450ec1339c4f4726a3f55aaad15c0","unstructured":"yes"} */ pub driver: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7090f85286eaab569212ab6104d54a65ee5d5eaeaed65063e73738911492d149","unstructured":"yes"} */ pub vendor_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b32a3c9a26babdc5408cd2b8a87937f3c9189dcb44ad0f485d20c14d02fef73","unstructured":"yes"} */ pub device_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnumerateDevicesOutput {
    pub vendor_id_filter: Option<String>,
    pub class_code_filter: Option<String>,
    pub devices: Vec<PciDeviceRecord>,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDeviceInfoOutput {
    pub address: String,
    pub found: bool,
    pub device: Option<PciDeviceRecord>,
}

#[derive(Debug, Clone)]
struct ScanRequest {
    address: Option<String>,
    vendor_id: Option<String>,
    class_code: Option<String>,
}

trait PciProvider: Send + Sync {
    fn scan(&self, request: &ScanRequest) -> Result<Vec<PciDeviceRecord>>;
}

struct UdevPciProvider;

fn normalized_hex(raw: &str, width: usize, field: &str) -> Result<String> {
    anyhow::ensure!(
        raw.len() == width && raw.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{field} must contain exactly {width} hexadecimal digits without a 0x prefix"
    );
    Ok(raw.to_ascii_lowercase())
}

fn normalized_address(raw: &str) -> Result<String> {
    anyhow::ensure!(
        raw.is_ascii()
            && raw.len() == 12
            && raw.as_bytes()[4] == b':'
            && raw.as_bytes()[7] == b':'
            && raw.as_bytes()[10] == b'.',
        "PCI address must use exact domain:bus:slot.function syntax"
    );
    let domain = normalized_hex(&raw[0..4], 4, "PCI domain")?;
    let bus = normalized_hex(&raw[5..7], 2, "PCI bus")?;
    let slot = normalized_hex(&raw[8..10], 2, "PCI slot")?;
    let function = normalized_hex(&raw[11..12], 1, "PCI function")?;
    anyhow::ensure!(
        u8::from_str_radix(&slot, 16)? <= 0x1f,
        "PCI slot must be between 00 and 1f"
    );
    anyhow::ensure!(
        u8::from_str_radix(&function, 16)? <= 7,
        "PCI function must be between 0 and 7"
    );
    Ok(format!("{domain}:{bus}:{slot}.{function}"))
}

fn sysattr(device: &udev::Device, name: &str, width: usize) -> Result<String> {
    let value = device
        .attribute_value(name)
        .with_context(|| format!("PCI device is missing required '{name}' sysattr"))?
        .to_str()
        .with_context(|| format!("PCI '{name}' sysattr is not UTF-8"))?;
    normalized_hex(value.strip_prefix("0x").unwrap_or(value), width, name)
}

fn optional_sysattr(device: &udev::Device, name: &str, width: usize) -> Result<Option<String>> {
    device
        .attribute_value(name)
        .map(|value| {
            let value = value
                .to_str()
                .with_context(|| format!("PCI '{name}' sysattr is not UTF-8"))?;
            normalized_hex(value.strip_prefix("0x").unwrap_or(value), width, name)
        })
        .transpose()
}

fn optional_property(device: &udev::Device, name: &str) -> Option<String> {
    device
        .property_value(name)
        .map(|value| value.to_string_lossy().into_owned())
        .filter(|value| !value.is_empty())
}

fn device_record(device: &udev::Device) -> Result<PciDeviceRecord> {
    let address = device
        .sysname()
        .to_str()
        .context("PCI device sysname is not UTF-8")?;
    Ok(PciDeviceRecord {
        address: normalized_address(address)?,
        vendor_id: sysattr(device, "vendor", 4)?,
        device_id: sysattr(device, "device", 4)?,
        class_code: sysattr(device, "class", 6)?,
        subsystem_vendor_id: optional_sysattr(device, "subsystem_vendor", 4)?,
        subsystem_device_id: optional_sysattr(device, "subsystem_device", 4)?,
        revision: optional_sysattr(device, "revision", 2)?,
        driver: device
            .driver()
            .map(OsStr::to_string_lossy)
            .map(|value| value.into_owned()),
        vendor_name: optional_property(device, "ID_VENDOR_FROM_DATABASE"),
        device_name: optional_property(device, "ID_MODEL_FROM_DATABASE"),
    })
}

impl PciProvider for UdevPciProvider {
    fn scan(&self, request: &ScanRequest) -> Result<Vec<PciDeviceRecord>> {
        let mut enumerator = udev::Enumerator::new().context("create udev enumerator")?;
        enumerator
            .match_subsystem("pci")
            .context("filter udev PCI subsystem")?;
        if let Some(address) = &request.address {
            enumerator
                .match_sysname(address)
                .context("filter udev PCI address")?;
        }
        if let Some(vendor) = &request.vendor_id {
            enumerator
                .match_attribute("vendor", format!("0x{vendor}"))
                .context("filter udev PCI vendor sysattr")?;
        }
        if let Some(class) = &request.class_code {
            enumerator
                .match_attribute("class", format!("0x{class}"))
                .context("filter udev PCI class sysattr")?;
        }
        let devices = enumerator.scan_devices().context("scan udev PCI devices")?;
        let mut records = devices
            .map(|device| device_record(&device))
            .collect::<Result<Vec<_>>>()?;
        records.sort_by(|left, right| left.address.cmp(&right.address));
        Ok(records)
    }
}

fn dispatch_with_provider(
    provider: &dyn PciProvider,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "enumerate_devices" => {
            let input = serde_json::from_value::<EnumerateDevicesInput>(args.clone())
                .context("invalid enumerate_devices arguments")?;
            let vendor_id = input
                .vendor_id
                .map(|value| normalized_hex(&value, 4, "vendor_id"))
                .transpose()?;
            let class_code = input
                .class_code
                .map(|value| normalized_hex(&value, 6, "class_code"))
                .transpose()?;
            let devices = provider.scan(&ScanRequest {
                address: None,
                vendor_id: vendor_id.clone(),
                class_code: class_code.clone(),
            })?;
            Ok(serde_json::to_value(EnumerateDevicesOutput {
                vendor_id_filter: vendor_id,
                class_code_filter: class_code,
                total: u64::try_from(devices.len()).context("PCI device count overflow")?,
                devices,
            })?)
        }
        "get_device_info" => {
            let input = serde_json::from_value::<GetDeviceInfoInput>(args.clone())
                .context("invalid get_device_info arguments")?;
            let address = normalized_address(&input.address)?;
            let mut devices = provider.scan(&ScanRequest {
                address: Some(address.clone()),
                vendor_id: None,
                class_code: None,
            })?;
            anyhow::ensure!(devices.len() <= 1, "udev returned duplicate PCI addresses");
            let device = devices.pop();
            Ok(serde_json::to_value(GetDeviceInfoOutput {
                address,
                found: device.is_some(),
                device,
            })?)
        }
        other => anyhow::bail!("unknown pcidecl method '{other}'"),
    }
}

pub async fn dispatch_pcidecl_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let method = method.to_owned();
    let args = args.clone();
    tokio::task::spawn_blocking(move || dispatch_with_provider(&UdevPciProvider, &method, &args))
        .await
        .context("PCI udev provider task failed")?
}

pub(crate) fn pcidecl_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(PciState)).expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "pcidecl",
        "2.0.0",
        "Read-only PCI device inventory from libudev",
        &root,
    );
    schema.category = "hardware".into();
    schema.methods.insert(
        "enumerate_devices".into(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            EnumerateDevicesInput,
            EnumerateDevicesOutput,
        >(
            "enumerate_devices",
            SideEffect::Read,
            true,
            "pcidecl.read",
            "obs.hardware.pci.devices.enumerate@v2",
        ),
    );
    schema.methods.insert(
        "get_device_info".into(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            GetDeviceInfoInput,
            GetDeviceInfoOutput,
        >(
            "get_device_info",
            SideEffect::Read,
            true,
            "pcidecl.read",
            "obs.hardware.pci.device.info@v2",
        ),
    );
    schema.capabilities.insert(
        "pcidecl.read".into(),
        op_state_store::CapabilityDecl {
            id: "pcidecl.read".into(),
            description: "Grants: enumerate_devices, get_device_info.".into(),
        },
    );
    schema.example = Some(simd_json::json!({"provider":"libudev","mutation_supported":false}));
    schema
}

pub struct PciDeclPlugin;
impl Default for PciDeclPlugin {
    fn default() -> Self {
        Self
    }
}
impl PciDeclPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for PciDeclPlugin {
    fn name(&self) -> &str {
        "pcidecl"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(pcidecl_schema().subsidiary(|capability| matches!(capability, "pcidecl.read")))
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
            state_snapshot: simd_json::serde::to_owned_value(PciState::default())?,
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

inventory::submit! {
    crate::default_registry::PluginReg::new("pcidecl", |_ctx| std::sync::Arc::new(PciDeclPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        records: Result<Vec<PciDeviceRecord>, &'static str>,
        request: std::sync::Mutex<Option<ScanRequest>>,
    }
    impl PciProvider for Fixture {
        fn scan(&self, request: &ScanRequest) -> Result<Vec<PciDeviceRecord>> {
            *self.request.lock().unwrap() = Some(request.clone());
            self.records.clone().map_err(anyhow::Error::msg)
        }
    }
    fn record(address: &str) -> PciDeviceRecord {
        PciDeviceRecord {
            address: address.into(),
            vendor_id: "8086".into(),
            device_id: "15f3".into(),
            class_code: "020000".into(),
            subsystem_vendor_id: Some("8086".into()),
            subsystem_device_id: Some("0000".into()),
            revision: Some("03".into()),
            driver: Some("igc".into()),
            vendor_name: None,
            device_name: None,
        }
    }
    fn fixture(records: Result<Vec<PciDeviceRecord>, &'static str>) -> Fixture {
        Fixture {
            records,
            request: std::sync::Mutex::new(None),
        }
    }

    #[test]
    fn enumerate_applies_typed_normalized_filters_and_returns_records() {
        let provider = fixture(Ok(vec![record("0000:00:1f.6")]));
        let output = dispatch_with_provider(
            &provider,
            "enumerate_devices",
            &serde_json::json!({"vendor_id":"8086","class_code":"020000"}),
        )
        .unwrap();
        assert_eq!(output["total"], 1);
        assert_eq!(output["devices"][0]["driver"], "igc");
        let request = provider.request.lock().unwrap();
        assert_eq!(request.as_ref().unwrap().vendor_id.as_deref(), Some("8086"));
        assert_eq!(
            request.as_ref().unwrap().class_code.as_deref(),
            Some("020000")
        );
    }

    #[test]
    fn exact_lookup_distinguishes_missing_from_provider_error() {
        let missing = fixture(Ok(vec![]));
        let output = dispatch_with_provider(
            &missing,
            "get_device_info",
            &serde_json::json!({"address":"0000:00:1F.6"}),
        )
        .unwrap();
        assert_eq!(output["address"], "0000:00:1f.6");
        assert_eq!(output["found"], false);
        assert!(output["device"].is_null());

        let failed = fixture(Err("udev unavailable"));
        let error = dispatch_with_provider(
            &failed,
            "get_device_info",
            &serde_json::json!({"address":"0000:00:1f.6"}),
        )
        .unwrap_err();
        assert!(error.to_string().contains("udev unavailable"));
    }

    #[test]
    fn malformed_addresses_and_filters_reject_before_provider() {
        for (method, args) in [
            ("get_device_info", serde_json::json!({"address":"00:1f.6"})),
            (
                "get_device_info",
                serde_json::json!({"address":"0000:00:20.0"}),
            ),
            (
                "enumerate_devices",
                serde_json::json!({"vendor_id":"0x8086"}),
            ),
            ("enumerate_devices", serde_json::json!({"class_code":"02"})),
        ] {
            let provider = fixture(Ok(vec![]));
            assert!(dispatch_with_provider(&provider, method, &args).is_err());
            assert!(provider.request.lock().unwrap().is_none());
        }
    }

    #[test]
    fn schema_has_only_two_typed_read_methods() {
        let schema = pcidecl_schema();
        assert_eq!(schema.methods.len(), 2);
        assert!(schema.methods.contains_key("enumerate_devices"));
        assert!(schema.methods.contains_key("get_device_info"));
        let encoded = serde_json::to_string(&schema).unwrap();
        assert!(!encoded.contains("driver_override"));
        assert!(!encoded.contains("AckOutput"));
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "pcidecl",
        contract_sha256: "c10efd84586c2ef36b230494affec001419e987a1f992c8211ed473debbf4ad4",
        annotations_json: r####"{
"group#1c6ef976adba4953c3439e9dfbe2f8107e445d60e1697f7815f73e611e40c203":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c6ef976adba4953c3439e9dfbe2f8107e445d60e1697f7815f73e611e40c203","unstructured":"unresolved","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/properties/vendor_id"]},
"group#f7685164085f43fe7ee930c0845f3e026edb9bc926497e2d2f212a58cb58ad6a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7685164085f43fe7ee930c0845f3e026edb9bc926497e2d2f212a58cb58ad6a","unstructured":"unresolved","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/properties/class_code"]},
"group#98ffc80af6dda67881b24498155479eaa14bebf7d9c4bd5675feb50686839d03":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98ffc80af6dda67881b24498155479eaa14bebf7d9c4bd5675feb50686839d03","unstructured":"yes","targets":["method_input:get_device_info#/methods/get_device_info/args/properties/address"]},
"group#97691704ecc809cb295196535f51cacb3c8f847620ed240b5fdf3faa3352c21f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97691704ecc809cb295196535f51cacb3c8f847620ed240b5fdf3faa3352c21f","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/address","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/address"]},
"group#578c620f97c88dd6af5df4df83a9cc9012f53f91cc5d3f4e6a3875d4c5a1e387":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"578c620f97c88dd6af5df4df83a9cc9012f53f91cc5d3f4e6a3875d4c5a1e387","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/vendor_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/vendor_id"]},
"group#232fbdad852ee5cb8cca01a2f14140d3f752d101c66b398b60b7096747b9e0c2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"232fbdad852ee5cb8cca01a2f14140d3f752d101c66b398b60b7096747b9e0c2","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/device_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/device_id"]},
"group#9dea36ae3866ab15efa7fcd94c4d043d9ba5f8dd606dca886b71ba3c6bafb558":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9dea36ae3866ab15efa7fcd94c4d043d9ba5f8dd606dca886b71ba3c6bafb558","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/class_code","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/class_code"]},
"group#2f9d2b1e66da857c5c4925166ad96637a29e9f3da61460f66198a9b05fdf1817":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2f9d2b1e66da857c5c4925166ad96637a29e9f3da61460f66198a9b05fdf1817","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/subsystem_vendor_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/subsystem_vendor_id"]},
"group#6168a46587d2262469634368d9242d2b902deb341801bb1be33145b7117fef0b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6168a46587d2262469634368d9242d2b902deb341801bb1be33145b7117fef0b","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/subsystem_device_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/subsystem_device_id"]},
"group#707b5e781adc6c74d3b67c8f572bd4196223ced419dbde21efda3892b025a82e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"707b5e781adc6c74d3b67c8f572bd4196223ced419dbde21efda3892b025a82e","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/revision","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/revision"]},
"group#c3f429fd671d907848f1338c8d41d73a0a1450ec1339c4f4726a3f55aaad15c0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c3f429fd671d907848f1338c8d41d73a0a1450ec1339c4f4726a3f55aaad15c0","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/driver","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/driver"]},
"group#7090f85286eaab569212ab6104d54a65ee5d5eaeaed65063e73738911492d149":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7090f85286eaab569212ab6104d54a65ee5d5eaeaed65063e73738911492d149","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/vendor_name","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/vendor_name"]},
"group#1b32a3c9a26babdc5408cd2b8a87937f3c9189dcb44ad0f485d20c14d02fef73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b32a3c9a26babdc5408cd2b8a87937f3c9189dcb44ad0f485d20c14d02fef73","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/device_name","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/device_name"]},
"group#31bdc7e32eb4c18dff4df11068ecb900c7b5967d6ec1a05302bf54234fcc7f09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31bdc7e32eb4c18dff4df11068ecb900c7b5967d6ec1a05302bf54234fcc7f09","unstructured":"no","targets":["state#/fields/mutation_supported"]},
"group#0a98442afaabe7b936a5d1a147f2fea10f4ddbfab32cc76ab122dc7043592872":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a98442afaabe7b936a5d1a147f2fea10f4ddbfab32cc76ab122dc7043592872","unstructured":"yes","targets":["state#/fields/provider"]},
"group#c5e96f6767acae84812bebee02900601bae81df19ef46fe69279c60680584381":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5e96f6767acae84812bebee02900601bae81df19ef46fe69279c60680584381","unstructured":"no","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args"]},
"group#95a07c1a3875b7aaf40b421e2a3e18804395a421fd8d305a5d7d976d5a010d6e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"95a07c1a3875b7aaf40b421e2a3e18804395a421fd8d305a5d7d976d5a010d6e","unstructured":"no","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/additionalProperties"]},
"group#50540fb00436e5cac104e2623b0e6d4d883cc60bf8e8dfe992d4a35657a604fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"50540fb00436e5cac104e2623b0e6d4d883cc60bf8e8dfe992d4a35657a604fe","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns"]},
"group#7449bd1391cfd01ea42a41021f856dd6362e5d3c9aa06a8a3899c4638dd860fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7449bd1391cfd01ea42a41021f856dd6362e5d3c9aa06a8a3899c4638dd860fa","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord"]},
"group#b44ad7edffa4bfd6f90caa592e30c3fe71070876a444dbf827ff5d1aa76b1750":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b44ad7edffa4bfd6f90caa592e30c3fe71070876a444dbf827ff5d1aa76b1750","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/additionalProperties","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/additionalProperties"]},
"group#e832d3fe4e44a41783169c956eb4494c4a9675c562c911c227fa44b308195aef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e832d3fe4e44a41783169c956eb4494c4a9675c562c911c227fa44b308195aef","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/additionalProperties"]},
"group#36bf26671184b1bd3f0b369a3ddcdfb2cb6fea88745e3fd6a85f11ade9298a56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36bf26671184b1bd3f0b369a3ddcdfb2cb6fea88745e3fd6a85f11ade9298a56","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/class_code_filter"]},
"group#ce8dd1e8bba8b68bb90eb3b07f4cfedf01f5153519acda63acd1014599eac874":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_2","chunk_sha256":"94f86dd6ba7a369947b116ac4f02011ad89dd9c87c1cec9fa160b141e67df4d9","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"ce8dd1e8bba8b68bb90eb3b07f4cfedf01f5153519acda63acd1014599eac874","unstructured":"unresolved","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/devices"]},
"group#6c7965b777fdaab8fe3639e93050b286fd1be32e37352045c9f3af088243763a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c7965b777fdaab8fe3639e93050b286fd1be32e37352045c9f3af088243763a","unstructured":"unresolved","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/devices/items"]},
"group#650eb0f279bc469f905ae1cca1cc8e100759657d366586fbb65da49e4c71a04c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"650eb0f279bc469f905ae1cca1cc8e100759657d366586fbb65da49e4c71a04c","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/total"]},
"group#cd28abe828e324a376d11f94a6ca244638db74ade382560b9423948b8db4ad89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd28abe828e324a376d11f94a6ca244638db74ade382560b9423948b8db4ad89","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/vendor_id_filter"]},
"group#52ade38dfd6dd6718fd2028bdb25de6fb20fb5e53e294ed84fe7efc48fad8fb3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52ade38dfd6dd6718fd2028bdb25de6fb20fb5e53e294ed84fe7efc48fad8fb3","unstructured":"unresolved","targets":["method_input:get_device_info#/methods/get_device_info/args"]},
"group#dec9db88b46ddcc3386f7f97b151c2ea1166fee12862ad1e7c95b402d5b966fc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dec9db88b46ddcc3386f7f97b151c2ea1166fee12862ad1e7c95b402d5b966fc","unstructured":"no","targets":["method_input:get_device_info#/methods/get_device_info/args/additionalProperties"]},
"group#56b9664d0c8fe36a4e9ecc2d6efa37fbf2a1c0f6ef5a70a9d68a6dd3dddb1a83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"56b9664d0c8fe36a4e9ecc2d6efa37fbf2a1c0f6ef5a70a9d68a6dd3dddb1a83","unstructured":"unresolved","targets":["method_result:get_device_info#/methods/get_device_info/returns"]},
"group#c995965198808f61c0be87bcccf20a470497b8fa499c26a17a6d583f7dd78148":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c995965198808f61c0be87bcccf20a470497b8fa499c26a17a6d583f7dd78148","unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/additionalProperties"]},
"group#ff0dcc82c89051422fe91626689856d7746ce9bb45d3252c477cfb451937f898":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff0dcc82c89051422fe91626689856d7746ce9bb45d3252c477cfb451937f898","unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/address"]},
"group#adb59d5eb1ea3ff56c5bb62323b9a9b888b5fe83f6269a80128e9847ae217e74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adb59d5eb1ea3ff56c5bb62323b9a9b888b5fe83f6269a80128e9847ae217e74","unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device"]},
"group#8ca5fbfb879ddd9bc0a7340b6ff4764ab0293790771585724d2a06f79d0a302a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8ca5fbfb879ddd9bc0a7340b6ff4764ab0293790771585724d2a06f79d0a302a","unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device/anyOf/0"]},
"group#ba48d854065c7768a6c628dd3dfe80719716adee7707dd063f0cf22e301c2f45":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba48d854065c7768a6c628dd3dfe80719716adee7707dd063f0cf22e301c2f45","unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device/anyOf/1"]},
"group#b341bafa5cf8899e8a1944a4c3ddcc6b06d4fd053a3dacb9f7e5a00dde88cce7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b341bafa5cf8899e8a1944a4c3ddcc6b06d4fd053a3dacb9f7e5a00dde88cce7","unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/found"]}
}"####,
    }
}
// End source-owned Jev field context.
