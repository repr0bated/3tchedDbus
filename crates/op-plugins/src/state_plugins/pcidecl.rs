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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2dc4aab93f3cb6050d7bca474792ca7121e184af1fb730ac2f4af8edcee2978","st":[57,570,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ /// Four hexadecimal digits, without the sysfs `0x` prefix.
    #[serde(default)]
    pub vendor_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cffdf3f6bf79b699adfeeeaaf3978617cb2a457f9a3f228f296713884fdb141a","st":[57,460,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ /// Six hexadecimal digits, without the sysfs `0x` prefix.
    #[serde(default)]
    pub class_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDeviceInfoInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e66e2303552e8828d0e215317418c41b22e3f6f08f94a99b7fe1b94283847380","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Canonical domain:bus:slot.function PCI address, for example 0000:00:1f.6.
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PciDeviceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9573a56d8e451ffeac5fd5277278d172be3d72ae2ff11da5313d02d4d0bd257e","st":[57,820,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65f0bfb6e1e917e283f2a1a515aa194cc605cf87605278533b0d72dacc3f0820","st":[42,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub vendor_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"50c6833284c796312946e29b00702399058a2802c27b364779808f4f4ac4f0b8","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub device_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7a2dd8e5545d2c2b70e974525179f7c4604ac61341083d64c66b76a3cd3fd13","st":[24,290,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub class_code: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"305e13c63572139ef173b4c1e2ced40acb80d3e3b2f45ea12997d0f4006c398d","st":[42,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub subsystem_vendor_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e2d9ab42e59321200a0fde9d6cd5fae559081197fc8db2679684d5b5618e722","st":[57,700,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub subsystem_device_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86ce0d613e04899938c9d7ba1c8d33ffe0ad6b4d6c69698f7f6f5cf76370c27e","st":[76,930,3],"unstructured":"yes","semantic_type_hint":"version"} */ pub revision: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dabdde5301bf8c10d2379316ea15f6fff15790bdd76e20243b372e7d17cbff92","st":[66,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub driver: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b96cc4ede045f000ecbf6dc5e8d535a61ef19265b9414160735e1701d8b37d71","st":[43,850,3],"unstructured":"yes","semantic_type_hint":"organization_name"} */ pub vendor_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13fc632eb48dfe4739d92ccc2006ea87e51e7e4f3827ce17ffa5dfb718953e2e","st":[66,870,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub device_name: Option<String>,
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
"group#f2dc4aab93f3cb6050d7bca474792ca7121e184af1fb730ac2f4af8edcee2978":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2dc4aab93f3cb6050d7bca474792ca7121e184af1fb730ac2f4af8edcee2978","st":[57,570,3],"unstructured":"unresolved","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/properties/vendor_id"]},
"group#cffdf3f6bf79b699adfeeeaaf3978617cb2a457f9a3f228f296713884fdb141a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cffdf3f6bf79b699adfeeeaaf3978617cb2a457f9a3f228f296713884fdb141a","st":[57,460,3],"unstructured":"unresolved","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/properties/class_code"]},
"group#e66e2303552e8828d0e215317418c41b22e3f6f08f94a99b7fe1b94283847380":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e66e2303552e8828d0e215317418c41b22e3f6f08f94a99b7fe1b94283847380","st":[57,900,3],"unstructured":"yes","targets":["method_input:get_device_info#/methods/get_device_info/args/properties/address"]},
"group#9573a56d8e451ffeac5fd5277278d172be3d72ae2ff11da5313d02d4d0bd257e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9573a56d8e451ffeac5fd5277278d172be3d72ae2ff11da5313d02d4d0bd257e","st":[57,820,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/address","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/address"]},
"group#65f0bfb6e1e917e283f2a1a515aa194cc605cf87605278533b0d72dacc3f0820":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65f0bfb6e1e917e283f2a1a515aa194cc605cf87605278533b0d72dacc3f0820","st":[42,480,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/vendor_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/vendor_id"]},
"group#50c6833284c796312946e29b00702399058a2802c27b364779808f4f4ac4f0b8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"50c6833284c796312946e29b00702399058a2802c27b364779808f4f4ac4f0b8","st":[57,910,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/device_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/device_id"]},
"group#e7a2dd8e5545d2c2b70e974525179f7c4604ac61341083d64c66b76a3cd3fd13":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7a2dd8e5545d2c2b70e974525179f7c4604ac61341083d64c66b76a3cd3fd13","st":[24,290,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/class_code","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/class_code"]},
"group#305e13c63572139ef173b4c1e2ced40acb80d3e3b2f45ea12997d0f4006c398d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"305e13c63572139ef173b4c1e2ced40acb80d3e3b2f45ea12997d0f4006c398d","st":[42,530,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/subsystem_vendor_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/subsystem_vendor_id"]},
"group#1e2d9ab42e59321200a0fde9d6cd5fae559081197fc8db2679684d5b5618e722":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e2d9ab42e59321200a0fde9d6cd5fae559081197fc8db2679684d5b5618e722","st":[57,700,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/subsystem_device_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/subsystem_device_id"]},
"group#86ce0d613e04899938c9d7ba1c8d33ffe0ad6b4d6c69698f7f6f5cf76370c27e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86ce0d613e04899938c9d7ba1c8d33ffe0ad6b4d6c69698f7f6f5cf76370c27e","st":[76,930,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/revision","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/revision"]},
"group#dabdde5301bf8c10d2379316ea15f6fff15790bdd76e20243b372e7d17cbff92":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dabdde5301bf8c10d2379316ea15f6fff15790bdd76e20243b372e7d17cbff92","st":[66,490,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/driver","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/driver"]},
"group#b96cc4ede045f000ecbf6dc5e8d535a61ef19265b9414160735e1701d8b37d71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b96cc4ede045f000ecbf6dc5e8d535a61ef19265b9414160735e1701d8b37d71","st":[43,850,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/vendor_name","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/vendor_name"]},
"group#13fc632eb48dfe4739d92ccc2006ea87e51e7e4f3827ce17ffa5dfb718953e2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13fc632eb48dfe4739d92ccc2006ea87e51e7e4f3827ce17ffa5dfb718953e2e","st":[66,870,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/device_name","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/device_name"]},
"group#4560584fae4ee05cc6dddddcc26752a1c729fe718ae5a124d4d8ba6692435022":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4560584fae4ee05cc6dddddcc26752a1c729fe718ae5a124d4d8ba6692435022","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/mutation_supported"]},
"group#3b1ce4b30d7c34fbd0b2c0a7187e29e87f7206beec0a1c166145e88e9a545437":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b1ce4b30d7c34fbd0b2c0a7187e29e87f7206beec0a1c166145e88e9a545437","st":[66,440,3],"unstructured":"yes","targets":["state#/fields/provider"]},
"group#81235549b23d093a45674539dba88c409cbcc773273df2d177d7edd8ab351525":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"81235549b23d093a45674539dba88c409cbcc773273df2d177d7edd8ab351525","st":[65,1000,2],"unstructured":"no","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args"]},
"group#bb6f4b31e624ff856f98a5ef364a1b316f6b2442a4637f8b5a96e4906b29734e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bb6f4b31e624ff856f98a5ef364a1b316f6b2442a4637f8b5a96e4906b29734e","st":[58,1000,2],"unstructured":"no","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/additionalProperties"]},
"group#c551f5dab77d6f44fd01d4a52f15e34740e9b75161f34b09c83a17780c8c6fd6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c551f5dab77d6f44fd01d4a52f15e34740e9b75161f34b09c83a17780c8c6fd6","st":[65,1000,2],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns"]},
"group#f647d33654b1de2752a4af7f38fee8efd231a4e9255c5cd40086d19f18861ad8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f647d33654b1de2752a4af7f38fee8efd231a4e9255c5cd40086d19f18861ad8","st":[65,730,3],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord"]},
"group#6117cedbadd0ae8f393d8a5a549d6e6f2bf2c1882e0fc96cf2bcba6e584a094c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6117cedbadd0ae8f393d8a5a549d6e6f2bf2c1882e0fc96cf2bcba6e584a094c","st":[58,1000,2],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/additionalProperties","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/additionalProperties"]},
"group#8a51bbcef4e036ea97f9e5645caa9b87f8b7e9645bd6457872a9d905eb0db8c6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a51bbcef4e036ea97f9e5645caa9b87f8b7e9645bd6457872a9d905eb0db8c6","st":[58,1000,2],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/additionalProperties"]},
"group#b7ee7132cb75abf177827205a37e1055e6e2d5b16777eed86b6f77c33402234f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7ee7132cb75abf177827205a37e1055e6e2d5b16777eed86b6f77c33402234f","st":[55,250,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/class_code_filter"]},
"group#e4760240552f47ac4056a4f97131cf08b3b6b72ad89be9e79ecdd07fbd87f083":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_2","chunk_sha256":"94f86dd6ba7a369947b116ac4f02011ad89dd9c87c1cec9fa160b141e67df4d9","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"e4760240552f47ac4056a4f97131cf08b3b6b72ad89be9e79ecdd07fbd87f083","st":[3,980,3],"unstructured":"unresolved","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/devices"]},
"group#8e3beb94a3d49f35022d1e8c91af5caac48ee1c89839d3dfdcc2bbb6b8e0e519":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e3beb94a3d49f35022d1e8c91af5caac48ee1c89839d3dfdcc2bbb6b8e0e519","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/devices/items"]},
"group#35e2ee12eb95a68590431cf284e1b4e119703675f0618ff6030a5ad0c82be164":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"35e2ee12eb95a68590431cf284e1b4e119703675f0618ff6030a5ad0c82be164","st":[8,950,3],"unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/total"]},
"group#a431b9afe6e6f68e2fc74b8693048bc54701fc11fe7082611e6b658a18fe0db5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a431b9afe6e6f68e2fc74b8693048bc54701fc11fe7082611e6b658a18fe0db5","st":[57,370,3],"unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/vendor_id_filter"]},
"group#b4c055b916560ddfc476ff37653c202ea698f5d54eeca85984da072a02c52a71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b4c055b916560ddfc476ff37653c202ea698f5d54eeca85984da072a02c52a71","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_device_info#/methods/get_device_info/args"]},
"group#3296c1908a89ae66187452175816f0816b721c7e647980bd806bb3afbfeef564":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3296c1908a89ae66187452175816f0816b721c7e647980bd806bb3afbfeef564","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_device_info#/methods/get_device_info/args/additionalProperties"]},
"group#65bbba6f8969bea0fb81adf8180f6c98182a758c5b8bfd34d30d239c80778990":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65bbba6f8969bea0fb81adf8180f6c98182a758c5b8bfd34d30d239c80778990","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:get_device_info#/methods/get_device_info/returns"]},
"group#3b18cb52809784f40e63a9aa1747053a38beef6527accadf34bf0924fcba68a3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3b18cb52809784f40e63a9aa1747053a38beef6527accadf34bf0924fcba68a3","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/additionalProperties"]},
"group#68763dfbcba62c05cd6bba770731db4ed13654d04d13db6b4ca42703b8f683c9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68763dfbcba62c05cd6bba770731db4ed13654d04d13db6b4ca42703b8f683c9","st":[70,350,3],"unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/address"]},
"group#5247c41dbebedc532595cb6514ac2ce89bf3383eccd7bf85767914ec758f26ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5247c41dbebedc532595cb6514ac2ce89bf3383eccd7bf85767914ec758f26ff","st":[65,860,3],"unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device"]},
"group#8338f3c26a3eac5dc163da0cfdf4ec89690ce0605ab142bf88641fccc9ad79dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8338f3c26a3eac5dc163da0cfdf4ec89690ce0605ab142bf88641fccc9ad79dd","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device/anyOf/0"]},
"group#0a5ddf8a9a34bae2c1783439795c7c0712dd622c7b4660224ca48120616f6f03":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a5ddf8a9a34bae2c1783439795c7c0712dd622c7b4660224ca48120616f6f03","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device/anyOf/1"]},
"group#ee8dce0706420f6ca6953602908936033d86ffebed22a6d55035e0e1c6035346":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ee8dce0706420f6ca6953602908936033d86ffebed22a6d55035e0e1c6035346","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/found"]}
}"####,
    }
}
// End source-owned Jev field context.
