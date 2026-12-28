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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"beb427fc9f41ceee3ebc60b714983b73b8033c4b3159c4f26d9fc0a0fbabaa8b","st":[57,570,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ /// Four hexadecimal digits, without the sysfs `0x` prefix.
    #[serde(default)]
    pub vendor_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3e4c16b7e72c0751a72ee3a2ca126658945786350de005c6b8a4409ff7a5ab1","st":[57,460,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ /// Six hexadecimal digits, without the sysfs `0x` prefix.
    #[serde(default)]
    pub class_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDeviceInfoInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec4fe6ef4bebcd946bc0c239a0ff81f8c925ef4f68c91c1072ba5b0c4879c637","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Canonical domain:bus:slot.function PCI address, for example 0000:00:1f.6.
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PciDeviceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6aa848b5155d7986ea5525d6800fca5d554f43cb4bebb1ebf3c076f544011a18","st":[57,820,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ac09ee509df1ba60292be41f4a08b980bcd04954f5f3b8a4eb5dec17e077cb0","st":[42,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub vendor_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cf72715a4ff25a76683a16626ae99851c12405ab877c0770a9da8b5fa693ddc8","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub device_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2aad06e5755a968594ad8eb0ec64bd8477cb7d37cc0783b8b6d8e0aa804b97b3","st":[24,290,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub class_code: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"a7996e7f664b61d7fcf1805e586211cfa2414b2c70bb1eb4af30128d1a46f2dc","st":[42,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub subsystem_vendor_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b64908e5a1ce29ae94273126c5c73d59eadf745368296b2e123b1a8865cba03e","st":[57,700,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub subsystem_device_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfd6765c5aef56ebd8a5f1f4e0bb9d236d167ea530a11ccb9bfc6a30cddf7483","st":[76,930,3],"unstructured":"yes","semantic_type_hint":"version"} */ pub revision: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a2fbb5d1704010c1ac1a9fcb18bd68ad1e562879a00254a1a2cbe67b29520e2d","st":[66,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub driver: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4495a304c463eec3abd863632700dc0980e6425e12cccd5921547f7af18d545d","st":[43,850,3],"unstructured":"yes","semantic_type_hint":"organization_name"} */ pub vendor_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad0610cd78fe72871814680c0e5a963f9f3e3d1be30580ac70ed42c9a10d6292","st":[66,870,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub device_name: Option<String>,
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
"group#beb427fc9f41ceee3ebc60b714983b73b8033c4b3159c4f26d9fc0a0fbabaa8b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"beb427fc9f41ceee3ebc60b714983b73b8033c4b3159c4f26d9fc0a0fbabaa8b","st":[57,570,3],"unstructured":"unresolved","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/properties/vendor_id"]},
"group#d3e4c16b7e72c0751a72ee3a2ca126658945786350de005c6b8a4409ff7a5ab1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3e4c16b7e72c0751a72ee3a2ca126658945786350de005c6b8a4409ff7a5ab1","st":[57,460,3],"unstructured":"unresolved","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/properties/class_code"]},
"group#ec4fe6ef4bebcd946bc0c239a0ff81f8c925ef4f68c91c1072ba5b0c4879c637":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec4fe6ef4bebcd946bc0c239a0ff81f8c925ef4f68c91c1072ba5b0c4879c637","st":[57,900,3],"unstructured":"yes","targets":["method_input:get_device_info#/methods/get_device_info/args/properties/address"]},
"group#6aa848b5155d7986ea5525d6800fca5d554f43cb4bebb1ebf3c076f544011a18":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6aa848b5155d7986ea5525d6800fca5d554f43cb4bebb1ebf3c076f544011a18","st":[57,820,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/address","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/address"]},
"group#8ac09ee509df1ba60292be41f4a08b980bcd04954f5f3b8a4eb5dec17e077cb0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ac09ee509df1ba60292be41f4a08b980bcd04954f5f3b8a4eb5dec17e077cb0","st":[42,480,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/vendor_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/vendor_id"]},
"group#cf72715a4ff25a76683a16626ae99851c12405ab877c0770a9da8b5fa693ddc8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cf72715a4ff25a76683a16626ae99851c12405ab877c0770a9da8b5fa693ddc8","st":[57,910,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/device_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/device_id"]},
"group#2aad06e5755a968594ad8eb0ec64bd8477cb7d37cc0783b8b6d8e0aa804b97b3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2aad06e5755a968594ad8eb0ec64bd8477cb7d37cc0783b8b6d8e0aa804b97b3","st":[24,290,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/class_code","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/class_code"]},
"group#a7996e7f664b61d7fcf1805e586211cfa2414b2c70bb1eb4af30128d1a46f2dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"a7996e7f664b61d7fcf1805e586211cfa2414b2c70bb1eb4af30128d1a46f2dc","st":[42,530,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/subsystem_vendor_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/subsystem_vendor_id"]},
"group#b64908e5a1ce29ae94273126c5c73d59eadf745368296b2e123b1a8865cba03e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b64908e5a1ce29ae94273126c5c73d59eadf745368296b2e123b1a8865cba03e","st":[57,700,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/subsystem_device_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/subsystem_device_id"]},
"group#bfd6765c5aef56ebd8a5f1f4e0bb9d236d167ea530a11ccb9bfc6a30cddf7483":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfd6765c5aef56ebd8a5f1f4e0bb9d236d167ea530a11ccb9bfc6a30cddf7483","st":[76,930,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/revision","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/revision"]},
"group#a2fbb5d1704010c1ac1a9fcb18bd68ad1e562879a00254a1a2cbe67b29520e2d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a2fbb5d1704010c1ac1a9fcb18bd68ad1e562879a00254a1a2cbe67b29520e2d","st":[66,490,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/driver","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/driver"]},
"group#4495a304c463eec3abd863632700dc0980e6425e12cccd5921547f7af18d545d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4495a304c463eec3abd863632700dc0980e6425e12cccd5921547f7af18d545d","st":[43,850,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/vendor_name","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/vendor_name"]},
"group#ad0610cd78fe72871814680c0e5a963f9f3e3d1be30580ac70ed42c9a10d6292":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad0610cd78fe72871814680c0e5a963f9f3e3d1be30580ac70ed42c9a10d6292","st":[66,870,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/device_name","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/device_name"]},
"group#ddcecd9515119903ed4beea73cf9392410fe13c06e6199cbcfa434164f53f605":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ddcecd9515119903ed4beea73cf9392410fe13c06e6199cbcfa434164f53f605","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/mutation_supported"]},
"group#70757ddd0aa201f00e979006e1df5339b59db50089ddbcabcf8f74436c73df78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70757ddd0aa201f00e979006e1df5339b59db50089ddbcabcf8f74436c73df78","st":[66,440,3],"unstructured":"yes","targets":["state#/fields/provider"]},
"group#74c7f4761b285ad2c092ddb60a91e6f381955a528bb702fb8e810b0930e9a2db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"74c7f4761b285ad2c092ddb60a91e6f381955a528bb702fb8e810b0930e9a2db","st":[65,1000,2],"unstructured":"no","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args"]},
"group#3a2854a46c487bc626065b07f3bbbaa5a6d3cb60bd647c922c65c21ae13b1c68":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a2854a46c487bc626065b07f3bbbaa5a6d3cb60bd647c922c65c21ae13b1c68","st":[58,1000,2],"unstructured":"no","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/additionalProperties"]},
"group#f7eb89272a881c9dccb38bc4e6998ec849003c705d941ab4f8afb6b3219888d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f7eb89272a881c9dccb38bc4e6998ec849003c705d941ab4f8afb6b3219888d2","st":[65,1000,2],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns"]},
"group#7df4de54342253e74cf3908efa143de4636ad6ca008eb1183982e80a1270f58b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7df4de54342253e74cf3908efa143de4636ad6ca008eb1183982e80a1270f58b","st":[65,730,3],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord"]},
"group#b1d8edf22084e38404e2cb26dfb046257bc8217eaa0efe98d739ed102c1a4800":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b1d8edf22084e38404e2cb26dfb046257bc8217eaa0efe98d739ed102c1a4800","st":[58,1000,2],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/additionalProperties","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/additionalProperties"]},
"group#b4f58a4d8ceff80f2cb404f9e15b98ab486fc875adace6173aef05d693183c43":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b4f58a4d8ceff80f2cb404f9e15b98ab486fc875adace6173aef05d693183c43","st":[58,1000,2],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/additionalProperties"]},
"group#fe8e5d3fa6214932211c040749124a5bc5307033b87a22e8e03ac944c6794029":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe8e5d3fa6214932211c040749124a5bc5307033b87a22e8e03ac944c6794029","st":[55,250,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/class_code_filter"]},
"group#0f31e433a4858fce488fdd30aced046738abe4c581ba19871e0fb2c1886e2b11":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_2","chunk_sha256":"94f86dd6ba7a369947b116ac4f02011ad89dd9c87c1cec9fa160b141e67df4d9","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"0f31e433a4858fce488fdd30aced046738abe4c581ba19871e0fb2c1886e2b11","st":[3,980,3],"unstructured":"unresolved","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/devices"]},
"group#d2ed22f8d0ca7d84a5391f7e9ed97fb16b47e525011084ef2da90cd5830f4b9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2ed22f8d0ca7d84a5391f7e9ed97fb16b47e525011084ef2da90cd5830f4b9d","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/devices/items"]},
"group#b8fd250a9481d8442b249fac3f2c213e6ffc81a15f76548ebedf49301fcd2d7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b8fd250a9481d8442b249fac3f2c213e6ffc81a15f76548ebedf49301fcd2d7a","st":[8,950,3],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/total"]},
"group#7be10e259a91706d443b7fe4f408839bb1919664f9bf0abd59ace88293e7be75":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7be10e259a91706d443b7fe4f408839bb1919664f9bf0abd59ace88293e7be75","st":[57,370,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/vendor_id_filter"]},
"group#8f86b2cd9c6dff51235a63b1522c220c8cabf782d593a68c5bac7ae78e2c7916":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f86b2cd9c6dff51235a63b1522c220c8cabf782d593a68c5bac7ae78e2c7916","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_device_info#/methods/get_device_info/args"]},
"group#e456ea0e83cfed9561030c8754dad802873ce3acd3fbf562904ed0c634a49a9b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e456ea0e83cfed9561030c8754dad802873ce3acd3fbf562904ed0c634a49a9b","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_device_info#/methods/get_device_info/args/additionalProperties"]},
"group#a0bb9acbfb8e6c4905731c243b0e83a43a0461f35a2b148575da417dd4e31ce6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0bb9acbfb8e6c4905731c243b0e83a43a0461f35a2b148575da417dd4e31ce6","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:get_device_info#/methods/get_device_info/returns"]},
"group#da3209132a0d046b55a9691341818465b68e5dbfb81f4d5ee5688e5e64a72019":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"da3209132a0d046b55a9691341818465b68e5dbfb81f4d5ee5688e5e64a72019","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/additionalProperties"]},
"group#04acb1f6179333ef5aaed968112d7d3a9a29edea08108a2d7336d9452673eda1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04acb1f6179333ef5aaed968112d7d3a9a29edea08108a2d7336d9452673eda1","st":[70,350,3],"unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/address"]},
"group#25f37f44c6cb446282b6a8b82e6f7b4857cfb4b8340b0e6fb6fee02f353c876f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25f37f44c6cb446282b6a8b82e6f7b4857cfb4b8340b0e6fb6fee02f353c876f","st":[65,860,3],"unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device"]},
"group#96f7c2499dccd2086d100978c03b7671c85dcb8498f4850f15a63198a434fb7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"96f7c2499dccd2086d100978c03b7671c85dcb8498f4850f15a63198a434fb7f","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device/anyOf/0"]},
"group#d19c8dd27836eec879ca72d1af95e971ecfcc4237acb417ec2b820c753476ea4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d19c8dd27836eec879ca72d1af95e971ecfcc4237acb417ec2b820c753476ea4","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device/anyOf/1"]},
"group#b21b54e255bf988b7971addee0eb470d58c896c125a7e27095ac7baa95123ae6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b21b54e255bf988b7971addee0eb470d58c896c125a7e27095ac7baa95123ae6","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/found"]}
}"####,
    }
}
// End source-owned Jev field context.
