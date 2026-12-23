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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c9c03cf435a81c999371f67fbcfcc897bbdb84a50a281f8a7d4bab79d0916d8","unstructured":"unresolved"} */ /// Four hexadecimal digits, without the sysfs `0x` prefix.
    #[serde(default)]
    pub vendor_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31e0209dd232eda7dc08a9ca21dc50e99b33c5b5dbfc1fab0ffbf029e1d411d5","unstructured":"unresolved"} */ /// Six hexadecimal digits, without the sysfs `0x` prefix.
    #[serde(default)]
    pub class_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDeviceInfoInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de608d0e5af1211d3cc2cf703eec93ed5dc2ae5fbad27f45d7a5b4d4b8a5f691","unstructured":"yes"} */ /// Canonical domain:bus:slot.function PCI address, for example 0000:00:1f.6.
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PciDeviceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29b7e0824d64c1206fe6f87defd9f85bbabffee72ada3405895e04285ebb56f4","unstructured":"yes"} */ pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fab8590824892293223fb6d41a84849a5605fee2c7c445a3df2c334f2e98e482","unstructured":"yes"} */ pub vendor_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6599b7e7a7cdca13b8a6b780970f43a481ce25d2963f151940d3bb0ddef126ac","unstructured":"yes"} */ pub device_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7f02cc32455f41b373e8b0aa64997485e64e86f8bbd16020f97c30a6c2a8fad","unstructured":"yes"} */ pub class_code: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"21935b42100c794a2d49c277fff4578c669ffc68398df7534358a97cb22cdbbf","unstructured":"yes"} */ pub subsystem_vendor_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fa6d61e3bf4d51935b90faa99dfc148327ee2fc0f62beebc751a17c67812633","unstructured":"yes"} */ pub subsystem_device_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1af0e583f451ebb84af7afd4323b4ddb2d631ea9397d92e954845d8200ffb2ec","unstructured":"yes"} */ pub revision: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c3cdf2a62772fb8f8b7cc93aab5144fd2a10c27572234e7e819f27d00b373b4c","unstructured":"yes"} */ pub driver: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d62bcc06e587bdbc976fe61fe8172fd70502818d7a9b870fcfb11482e99167f0","unstructured":"yes"} */ pub vendor_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0476503e4fe89e3349ecb1040ce4ad736ce6159ce6efea327f2df3204e3f625b","unstructured":"yes"} */ pub device_name: Option<String>,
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
"group#8c9c03cf435a81c999371f67fbcfcc897bbdb84a50a281f8a7d4bab79d0916d8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c9c03cf435a81c999371f67fbcfcc897bbdb84a50a281f8a7d4bab79d0916d8","unstructured":"unresolved","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/properties/vendor_id"]},
"group#31e0209dd232eda7dc08a9ca21dc50e99b33c5b5dbfc1fab0ffbf029e1d411d5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31e0209dd232eda7dc08a9ca21dc50e99b33c5b5dbfc1fab0ffbf029e1d411d5","unstructured":"unresolved","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/properties/class_code"]},
"group#de608d0e5af1211d3cc2cf703eec93ed5dc2ae5fbad27f45d7a5b4d4b8a5f691":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de608d0e5af1211d3cc2cf703eec93ed5dc2ae5fbad27f45d7a5b4d4b8a5f691","unstructured":"yes","targets":["method_input:get_device_info#/methods/get_device_info/args/properties/address"]},
"group#29b7e0824d64c1206fe6f87defd9f85bbabffee72ada3405895e04285ebb56f4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29b7e0824d64c1206fe6f87defd9f85bbabffee72ada3405895e04285ebb56f4","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/address","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/address"]},
"group#fab8590824892293223fb6d41a84849a5605fee2c7c445a3df2c334f2e98e482":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fab8590824892293223fb6d41a84849a5605fee2c7c445a3df2c334f2e98e482","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/vendor_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/vendor_id"]},
"group#6599b7e7a7cdca13b8a6b780970f43a481ce25d2963f151940d3bb0ddef126ac":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6599b7e7a7cdca13b8a6b780970f43a481ce25d2963f151940d3bb0ddef126ac","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/device_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/device_id"]},
"group#e7f02cc32455f41b373e8b0aa64997485e64e86f8bbd16020f97c30a6c2a8fad":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7f02cc32455f41b373e8b0aa64997485e64e86f8bbd16020f97c30a6c2a8fad","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/class_code","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/class_code"]},
"group#21935b42100c794a2d49c277fff4578c669ffc68398df7534358a97cb22cdbbf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"21935b42100c794a2d49c277fff4578c669ffc68398df7534358a97cb22cdbbf","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/subsystem_vendor_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/subsystem_vendor_id"]},
"group#1fa6d61e3bf4d51935b90faa99dfc148327ee2fc0f62beebc751a17c67812633":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fa6d61e3bf4d51935b90faa99dfc148327ee2fc0f62beebc751a17c67812633","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/subsystem_device_id","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/subsystem_device_id"]},
"group#1af0e583f451ebb84af7afd4323b4ddb2d631ea9397d92e954845d8200ffb2ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1af0e583f451ebb84af7afd4323b4ddb2d631ea9397d92e954845d8200ffb2ec","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/revision","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/revision"]},
"group#c3cdf2a62772fb8f8b7cc93aab5144fd2a10c27572234e7e819f27d00b373b4c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c3cdf2a62772fb8f8b7cc93aab5144fd2a10c27572234e7e819f27d00b373b4c","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/driver","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/driver"]},
"group#d62bcc06e587bdbc976fe61fe8172fd70502818d7a9b870fcfb11482e99167f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d62bcc06e587bdbc976fe61fe8172fd70502818d7a9b870fcfb11482e99167f0","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/vendor_name","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/vendor_name"]},
"group#0476503e4fe89e3349ecb1040ce4ad736ce6159ce6efea327f2df3204e3f625b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0476503e4fe89e3349ecb1040ce4ad736ce6159ce6efea327f2df3204e3f625b","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/properties/device_name","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/properties/device_name"]},
"group#8cebc7bc71826be626f4720caf4cb908b3c4202ceec992ac1ca5a6f241bd3cd7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cebc7bc71826be626f4720caf4cb908b3c4202ceec992ac1ca5a6f241bd3cd7","unstructured":"no","targets":["state#/fields/mutation_supported"]},
"group#5007ea95441b15894102c531f749549e879dfa6f49fbe00580b3d08def533d0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5007ea95441b15894102c531f749549e879dfa6f49fbe00580b3d08def533d0e","unstructured":"yes","targets":["state#/fields/provider"]},
"group#64c3a12d378b374a32ac29291feb64d9f9b0465a98784ea02f97912e0bedc1a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"64c3a12d378b374a32ac29291feb64d9f9b0465a98784ea02f97912e0bedc1a4","unstructured":"no","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args"]},
"group#928ba18a8aa6fc1cc49b6904625b74f6932c39528277a31356f4aec579c2c7a7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"928ba18a8aa6fc1cc49b6904625b74f6932c39528277a31356f4aec579c2c7a7","unstructured":"no","targets":["method_input:enumerate_devices#/methods/enumerate_devices/args/additionalProperties"]},
"group#775dda5aef3c479aeadc13d35858f58e525d1a1d2d5ec591a8b05786d7226758":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"775dda5aef3c479aeadc13d35858f58e525d1a1d2d5ec591a8b05786d7226758","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns"]},
"group#d874e17646f2df37ea49e8ecfb6d22e01f41db38a90fd8a6a1a7335f7cb54fc0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d874e17646f2df37ea49e8ecfb6d22e01f41db38a90fd8a6a1a7335f7cb54fc0","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord"]},
"group#35cdf3e08e163475b4996fcd371d75a443b98659be9bd1fd0016f9eb85d1ac56":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"35cdf3e08e163475b4996fcd371d75a443b98659be9bd1fd0016f9eb85d1ac56","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/$defs/PciDeviceRecord/additionalProperties","method_result:get_device_info#/methods/get_device_info/returns/$defs/PciDeviceRecord/additionalProperties"]},
"group#5642b6e380d676c4b94110f12ed03f380438c1295b7b7ce36c5ec75b30235249":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5642b6e380d676c4b94110f12ed03f380438c1295b7b7ce36c5ec75b30235249","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/additionalProperties"]},
"group#17375f8e54f391dd23cb07f21f2219997f56eaa2ede5ec6e4844e42b70c6658e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17375f8e54f391dd23cb07f21f2219997f56eaa2ede5ec6e4844e42b70c6658e","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/class_code_filter"]},
"group#5aff22d918e61668ec262cc530f4204aadc16066ac09a9a9ec79e30c0ccda424":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45b9379767bdf4f016922647_structured-v3_2","chunk_sha256":"94f86dd6ba7a369947b116ac4f02011ad89dd9c87c1cec9fa160b141e67df4d9","source_sha256":"b8fbd494d82534d5d081f95e872bd1d1d82f3582864367639edc8907db43cfc9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-8.md","version_id":"ver_45b9379767bdf4f016922647"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"5aff22d918e61668ec262cc530f4204aadc16066ac09a9a9ec79e30c0ccda424","unstructured":"unresolved","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/devices"]},
"group#ea4d5aca1fc3e55581ec0b8d292fd580a06a3022724c399e568eda20f5648e9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea4d5aca1fc3e55581ec0b8d292fd580a06a3022724c399e568eda20f5648e9e","unstructured":"unresolved","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/devices/items"]},
"group#fb2bc04e5192ba15a1a79e34766c6d9c53a53fb05c14bee4d2327b4197e659ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fb2bc04e5192ba15a1a79e34766c6d9c53a53fb05c14bee4d2327b4197e659ac","unstructured":"no","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/total"]},
"group#c9614c0186f3d968b5def96a8b1afc8b4a4a0f5839047bbdd08a00dd36a54ba0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9614c0186f3d968b5def96a8b1afc8b4a4a0f5839047bbdd08a00dd36a54ba0","unstructured":"yes","targets":["method_result:enumerate_devices#/methods/enumerate_devices/returns/properties/vendor_id_filter"]},
"group#9bb3d91f55c44f7014d7ed09eccd5778a23761e2faa51082d8a2f03084cc37f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9bb3d91f55c44f7014d7ed09eccd5778a23761e2faa51082d8a2f03084cc37f9","unstructured":"unresolved","targets":["method_input:get_device_info#/methods/get_device_info/args"]},
"group#4c522ea3cbfc916451b1b7296dbc2d8992ef83cd4fc34c480eeaf84e0a9c0eb4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c522ea3cbfc916451b1b7296dbc2d8992ef83cd4fc34c480eeaf84e0a9c0eb4","unstructured":"no","targets":["method_input:get_device_info#/methods/get_device_info/args/additionalProperties"]},
"group#e2a46dcc829d3dbdcb603c6ab8607f6ba1c0a5cdde44360c3994208bf4612504":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e2a46dcc829d3dbdcb603c6ab8607f6ba1c0a5cdde44360c3994208bf4612504","unstructured":"unresolved","targets":["method_result:get_device_info#/methods/get_device_info/returns"]},
"group#dd34b5614d30427901703be20f324f8939c7ae10bfccedcbaa7a0683d6707056":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dd34b5614d30427901703be20f324f8939c7ae10bfccedcbaa7a0683d6707056","unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/additionalProperties"]},
"group#c59e4a01128215c6ad2c2a435d0bf0782ff67192b34d8e76e2b2ab57e8e7774c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c59e4a01128215c6ad2c2a435d0bf0782ff67192b34d8e76e2b2ab57e8e7774c","unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/address"]},
"group#dfe529bd1af46ed84e1107e2fe0636d84946dedb14ac59dbcf23bbe6c4b76c6c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dfe529bd1af46ed84e1107e2fe0636d84946dedb14ac59dbcf23bbe6c4b76c6c","unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device"]},
"group#7ef2a3149eb1e80fa5f43fdc3e30dfa43b19a171e4834b03576c443ae74495ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"7ef2a3149eb1e80fa5f43fdc3e30dfa43b19a171e4834b03576c443ae74495ec","unstructured":"yes","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device/anyOf/0"]},
"group#0aafcc47a11672d95426595363a54ea710f780932a6d16e901e34601218311f3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0aafcc47a11672d95426595363a54ea710f780932a6d16e901e34601218311f3","unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/device/anyOf/1"]},
"group#8d54e855ae20b74bc1639cd14d22502ff2aa45bcd078775b9fced9f96be6ab25":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8d54e855ae20b74bc1639cd14d22502ff2aa45bcd078775b9fced9f96be6ab25","unstructured":"no","targets":["method_result:get_device_info#/methods/get_device_info/returns/properties/found"]}
}"####,
    }
}
// End source-owned Jev field context.
