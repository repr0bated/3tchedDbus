//! Typed model of Incus instance **devices**, faithful to the official Incus
//! API (`shared/api`: `map[string]map[string]string`).
//!
//! Incus stores every device value as a string (`"nat": "true"`, `"uid": "0"`).
//! To present a typed, schema-renderable model while round-tripping losslessly
//! with the REST API, numeric/boolean keys use the [`StrBool`]/[`StrInt`]
//! coercion newtypes: they deserialize from either a JSON string or a native
//! value and **always serialize back to a string**, so a `Device` round-trips
//! to the all-string map Incus expects.
//!
//! [`Device`] is an internally-tagged enum (`#[serde(tag = "type")]`) with one
//! variant per device type. Through [`super::schemars_adapter`] it renders into
//! the plugin schema as a `FieldType::OneOf` discriminated union (the `oneOf`
//! emitted by schemars for the tagged enum). The device *name* (the Incus map
//! key) is carried alongside in [`NamedDevice`] so the `devices` field renders
//! as `Array<OneOf<…>>` rather than an opaque map.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use simd_json::prelude::*;
use std::collections::BTreeMap;

/// A boolean Incus value stored on the wire as the string `"true"`/`"false"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrBool(pub bool);

impl Serialize for StrBool {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.0 { "true" } else { "false" })
    }
}

impl<'de> Deserialize<'de> for StrBool {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = StrBool;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a boolean or a boolean-like string")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<StrBool, E> {
                Ok(StrBool(v))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<StrBool, E> {
                match v.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => Ok(StrBool(true)),
                    "false" | "0" | "no" | "off" | "" => Ok(StrBool(false)),
                    other => Err(E::custom(format!("invalid boolean string: {other}"))),
                }
            }
        }
        d.deserialize_any(V)
    }
}

/// An integer Incus value stored on the wire as a decimal string (e.g. `"0"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrInt(pub i64);

impl Serialize for StrInt {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for StrInt {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = StrInt;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an integer or an integer-like string")
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<StrInt, E> {
                Ok(StrInt(v))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<StrInt, E> {
                Ok(StrInt(v as i64))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<StrInt, E> {
                v.trim()
                    .parse::<i64>()
                    .map(StrInt)
                    .map_err(|_| E::custom(format!("invalid integer string: {v}")))
            }
        }
        d.deserialize_any(V)
    }
}

/// A device paired with its Incus device name (the map key).
///
/// Renders as an object `{ name, device: oneOf<…> }`; the `device` union is the
/// schema-visible discriminated type. The REST layer flattens a `Vec` of these
/// into Incus's `map[name] -> { type, … }` and back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NamedDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"13c9c8d79dc514afeedcc01d38d685028afad22eb1816e6a428fcb98d9f6a9b6","unstructured":"yes"} */ /// Incus device name (the map key, e.g. `"eth0"`, `"grpc-socket"`).
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61a42bb52393e7f323a07c1691ad08e07fe2b7a2b0d471cbfa37671ff62e62c5","unstructured":"yes"} */ /// The typed device definition.
    pub device: Device,
}

/// A single Incus device, tagged by its `type` key.
///
/// One variant per official Incus device type. `nic`, `gpu` and `infiniband`
/// carry their sub-type selector (`nictype`/`gputype`) as a field rather than a
/// nested union, matching the flat `map[string]string` the API uses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Device {
    /// Network interface. `nictype` (or a managed `network`) selects the kind.
    Nic(NicDevice),
    /// Disk / filesystem / block volume mount.
    Disk(DiskDevice),
    /// Unix character device passthrough (containers only).
    UnixChar(UnixDevice),
    /// Unix block device passthrough (containers only).
    UnixBlock(UnixDevice),
    /// USB device passthrough.
    Usb(UsbDevice),
    /// GPU passthrough. `gputype` selects physical/mdev/mig/sriov.
    Gpu(GpuDevice),
    /// InfiniBand device. `nictype` selects physical/sriov.
    Infiniband(InfinibandDevice),
    /// Proxy device (port/socket forwarding between host and instance).
    Proxy(ProxyDevice),
    /// Hot-pluggable Unix device matched by vendor/product id.
    UnixHotplug(UnixHotplugDevice),
    /// Trusted Platform Module.
    Tpm(TpmDevice),
    /// Raw PCI passthrough (VMs only).
    Pci(PciDevice),
    /// Sentinel that removes an inherited device of the same name. No keys.
    None,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NicDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b4cdcc6e77e1d866a2a320b3dc8869a7c9b3caab91303cca580119db3c555937","unstructured":"unresolved"} */ /// Sub-type when not using a managed network: bridged, macvlan, sriov,
    /// physical, ipvlan, p2p, routed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nictype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"feb3e46a6e8e5c57809ef06646bced9b96a767e080288c669b0b53388e477268","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78d1ce5b88f476f271e6bfbd100d81993281e3ecb92e80c8372278d4162c35ed","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7429f0a805034d8865b24b60ce712b1974bf332362d487907dde1024e4c89146","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d225c5a5a6a3ab8cc0700931daf443f43448466d8fcfa83e8f89d07cc10a0932","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwaddr: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eff127dc0cd94d5f29e1ae2a33f83e8ff11706e279f46971dd6e27493ebc1d37","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dcbbfb23f19625670bac85741c0c3b152786dcedcf5f55a1c924db6a72302205","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mtu: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"32f02932055db6c9a9c6ef1f3ae89d74f3f73039a2931dc2bc6797dc438c841a","unstructured":"yes"} */ #[serde(
        rename = "boot.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub boot_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11788c9083017d130179b19bc157cb3b55f7411d8667c0ef0dcad1ac985e5a6d","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub vlan: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"29f984d4be61f65c6b5b40670bc10b293ef4b4eca01fc0247f9a6b357c34cbee","unstructured":"yes"} */ #[serde(
        rename = "vlan.tagged",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub vlan_tagged: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4aa1aab5756d331239dfbc349ba0fde5d0cea84825f77d3135a4e5ec2a84ff8e","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e6441fc486b11405c999c160e07706856a368b9fdfbaf271f581ed6684f423b","unstructured":"yes"} */ #[serde(
        rename = "ipv4.address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f01ab7ab0162d4c087ed0ad03d31710ce38d2651ebee499f4c12e7ef6611ffa3","unstructured":"yes"} */ #[serde(
        rename = "ipv4.gateway",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"32cbdd12e7654d2010da72fbca0e849541abc7fa873f2bd5452d10a340ebaf53","unstructured":"yes"} */ #[serde(
        rename = "ipv4.routes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_routes: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6f36d8f5962d05e1309b3bb90e4e0670b198c896ed4cf2eee1f7e904bb99efd","unstructured":"yes"} */ #[serde(
        rename = "ipv4.host_address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_host_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5ee5cf62a95f95ff365edc2fd609a39d76c9ab79be36014fd087c1bc8b78941e","unstructured":"yes"} */ #[serde(
        rename = "ipv4.host_tables",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_host_tables: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76ada847866b7d069d77ad3c9999edda0bce335cc0340f272065b396454da5f4","unstructured":"yes"} */ #[serde(
        rename = "ipv6.address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b49450cef7d25af17463e0cc8c3877fcee5aec20d504aa1b5713bf1bff188a5d","unstructured":"yes"} */ #[serde(
        rename = "ipv6.gateway",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2d2ee435ec5f61bbee760b18355d5aadb6a1492c2b9094d7351a50d1f8e40527","unstructured":"yes"} */ #[serde(
        rename = "ipv6.routes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_routes: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_531","chunk_sha256":"f931926fbc37d240d16a8902f6ff8084c7eac78fdacfd1f160e1fd51100176ef","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b2967e57d9775123e0dffa137b208c137c9d6ecb4e348dcfcfa8eb4c5311e65e","unstructured":"yes"} */ #[serde(
        rename = "limits.egress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_egress: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1d4598d81cc636eff9172cc4ece3eff607c544a989f363b26557028f281c851f","unstructured":"yes"} */ #[serde(
        rename = "limits.ingress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_ingress: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"97cb61c3123f458c5b0007ecacdedf3024fbe62d37e22d3d179d61a05819a593","unstructured":"yes"} */ #[serde(
        rename = "limits.max",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_max: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"011ed5f23dc0204ba6077b9b59b75b8513a54d397ad08a5976d5dd9baf2b098b","unstructured":"yes"} */ #[serde(
        rename = "limits.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub limits_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b2d71d369305914e0492f22872ccfb1338cfdbbf76d4228c9a9c085df3343015","unstructured":"yes"} */ #[serde(
        rename = "queue.tx.length",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub queue_tx_length: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca579c7611cdcb026bd308c59461a2713ab5d464c049854bcbf792a38f0e6341","unstructured":"yes"} */ #[serde(rename = "io.bus", default, skip_serializing_if = "Option::is_none")]
    pub io_bus: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"31f806a7dffabfb03da0455ea691285cbccdd40a2285e3d49dff6258fc6a09ad","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gvrp: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67b86a55e7231f214ef5be2a84ca65026b039e9cbb68af2dd2020a8c0f5adcb2","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub connected: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f8bfa9295fea9bd9b637ddc75f6166e3d83a75fa91c85a0b1ad2d40c9bf5674a","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceleration: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bdc4fd31a8f9e140a8ba6158eefdcb06eed477b5e5d23d4c67171c1fd57c2191","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2933e7ed28fee22d657271257ed848625ee0006d0f9c6babe5a5787b17826d0a","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3a464d2145692bc59a37d117fe35c2c3cae9e0f65c4eb39b67a58267ddab64f","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"45854bff0480dba4f6aad8ab445378182dd49b4b4b4e1e0a11aa2293ad58c8b6","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"66123cb32ed07753d1b2a196eb9586b018304a81b43194322b6cee278020f41b","unstructured":"yes"} */ #[serde(
        rename = "security.mac_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_mac_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f35aafc25ec4edccb7e419a3e3d1da8a33d04d77f6186dd5d9873950d1a495bf","unstructured":"yes"} */ #[serde(
        rename = "security.ipv4_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_ipv4_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"112b9e7d1b0490a1d00babd9ce99ac6cf7ddf9d425b4733716ba64bf799e10be","unstructured":"yes"} */ #[serde(
        rename = "security.ipv6_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_ipv6_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a96ccdbb5b3bb56dfe9348c3e783120abbf8a1f6c33905b4b24372d48e1867eb","unstructured":"yes"} */ #[serde(
        rename = "security.port_isolation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_port_isolation: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"826535864d58a3ea694b8b2442897870cc23f7764d2ea1bec067ddbdb586ba8e","unstructured":"yes"} */ #[serde(
        rename = "security.acls",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub security_acls: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DiskDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebd0f94db101a42f497f2c97f297891cef7781216d48ce6c51d40469ff4f3f22","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3f350e223d3f3ae2b65e7a2c8ad04dd129220ff198be8389c8e0e12db6e7542","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34b3ab3e7c65282a9dcd0269e73bc2c231aac1603465b8472b9cdf806c7f1691","unstructured":"unresolved"} */ /// Host-side mount-identity token for `source`: the first 16 hex chars of
    /// `sha256("dev:ino")` captured by the bridge observer, or `"-"` when the
    /// path was unstatable. Graph-asserts the mount-not-copy invariant (two
    /// devices mounting the same object share the token; a copy gets a new
    /// one) without exposing raw host inode numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_identity: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a153a4ca93cd31fa6e666f498b0bc560e1324ae07c6cda8c1908b73f6ddff488","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"893b43fd81f486e5332afb9cbffd1373d36ee12fafd0d7e4791a237f410fbddc","unstructured":"unresolved"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub readonly: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9917b3925be1b712d6f0114f7162dd2a3dcd35cd3cec93eb0f88cb3aed1b78a6","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"340986d4b822a636c1dddfeb97aa1e684d984e32a0fe7f055193546fa9261dff","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub recursive: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9005794dd5bf17b505ece4d1a1d7509d95bf2d05c9815e52cbfcd38dc85450e","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub shift: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7264ac31c0f26a5a7f8d81e8dd63fcc4a1935278baa34eba710802c9c7537c2a","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5e91532f44e31f80dce0fded84b9b286145a5b87fe39b159cf251fd6a24da55","unstructured":"yes"} */ #[serde(
        rename = "size.state",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub size_state: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"96546d9fd80b5f3641af52a19cc2f5adb95dea800dfd3bd44a3ba2b443b02cbd","unstructured":"yes"} */ #[serde(
        rename = "boot.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub boot_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cc95d9815dbcc85d7bbafe631fcfabac956631848914452c8eb3e0a2ae27fd5","unstructured":"yes"} */ #[serde(
        rename = "limits.read",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_read: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57a5f2e1d684ecb19b0653af4b935bd6a862a3bc3e88fcf3ac25cbed6cd012ed","unstructured":"yes"} */ #[serde(
        rename = "limits.write",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_write: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d790211b3da803f005d4302e4076a2554a4467b061aa2df755aa17f2a3febe6c","unstructured":"yes"} */ #[serde(
        rename = "limits.max",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_max: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"89e946febca931926fb24e7cfd8cf1c85a97eb0a670ecd1da6930a9a579cd60e","unstructured":"yes"} */ #[serde(rename = "io.bus", default, skip_serializing_if = "Option::is_none")]
    pub io_bus: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fa7b682c0fc0d23848ea0405bedce48330c50fdafef31c928cb5c2e9873c33e9","unstructured":"yes"} */ #[serde(rename = "io.cache", default, skip_serializing_if = "Option::is_none")]
    pub io_cache: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c608afaf9fa4ca44edcd7dc6b5203f28e7a57f67023df686d921f0179c3fc65","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagation: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f5632644088bcb36bdc6b84909d11903f6f39eab39c0d4995a72ea943216471","unstructured":"yes"} */ #[serde(
        rename = "raw.mount.options",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub raw_mount_options: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"882dc9c7094c74fb392ded80808ae34c1a804f9eed032fb7a44a7d7d484eec54","unstructured":"yes"} */ #[serde(
        rename = "ceph.cluster_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ceph_cluster_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b40483d8f80543989772cb6080c9e92a6a03230369abf10bbbff7cf025c09a2","unstructured":"yes"} */ #[serde(
        rename = "ceph.user_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ceph_user_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"21c72df76a7923a8e9a1364259da78ae32fc8bbbbc4a9e67ff12aadb4012375a","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wwn: Option<String>,
}

/// Shared by `unix-char` and `unix-block` (identical key set).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnixDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34b6176f91139c2c3673f0517093d35e731cedae4d4a651fe366471499bd903e","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f00b9d4ccbb061043d5924207a77664b646136c773e7b3fae7ec79e42000ea04","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1c67371241825ee49068f285a3cb5be3eeeec37821c6bbc9c0970120824ef64","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c97b48c9f3f2e915b819f7f0bbc3e82ca221f2fe5e985b024f00d42565818488","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aadf81cbea0ce3c20091302d3b4e75a5e2b13a9caa329383dbfaf4154e807318","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2da027c3e0093d03fbc3e81e7833e5c723244b5660aa7447fa89c266f71f9ca6","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub major: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf994bf0c3660deeced7d2739c4d6ee924008c0997f9f08b35d1952c6ae15d12","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub minor: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"17c9f2f360b67087ebd736e211d4e68bff36d6219a1429d2de0de2f3f3b617f1","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UsbDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_1054","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"1366487f039f58779d785ff156c942b9304c3a0c7f098c681865f8a54bd1aaad","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"910a3159b2d5fd74e479835e58d99eda0c2b9c0e373f0a00862a311a6b9cb5b1","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f19629c794c326f6c1cacf08fc26f7c3a53add6204f46401df3aa2577d6bd6db","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub busnum: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a7676e89d379b47501464e8cbaa00a5d523e6181200741eeb42aae5d26c8cdc7","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub devnum: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12032","chunk_sha256":"8d30dcda30f167f7609e982c973c8ee66b24a6661c0843a5027209731ed00620","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"c4070eb9e0e1d86b32196493d7614f4afcbbc335cac410793e6a9e1d0ca24e88","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1818","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"06895827917101c4bca26cba23739139eb8af48f5659d60ff38f59777f6a5dc9","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26ede139b8c51f2c850386e13ecce30b0954994aee2c29b400c4048589e51505","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"77fc8d4f751edc5051c9ecb1573793c35b0fd1d32565fe95024af52aeff6355c","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5b272484a2690405017af1001e7efe4e3f69e4bcf8b1ec1bead38132c22b411","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GpuDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c083fa25fb67373fa920e82fd38b10018d86941676c2129b8f0f28918890a773","unstructured":"yes"} */ /// Sub-type: physical (default), mdev, mig, sriov.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gputype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2632","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"cca6edccedef9b7fd4b59c574cf389f50862b10dc71e5b0340b0def6b131b308","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"218964e9bc6345732998554f2ccab262b0c372a588c6697954592997c0b2d60e","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"54a381d6f1e60bc0d2701d70ef8f71956df0884462c4594585b10c343a2a0a2f","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"754892ac48fd3114b5612381a010b7416c33e0588903dbaf9436eb20f5a1f769","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33410b50b5f2952a5270845b6918fcddec05b0a2d9e2c29322c17ad60a98680a","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ed9f9ae13a756f4464cab1fce67e5ba2a3f0701e1f8b1ea9dd0e44cbc1e40b1","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ffed78d3b3f22523604c083c930b2165ceb751a2852e31082c8a08c4bb39f17","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"549c92f750c60291f6fde20c40d5fbfa3f7e5429dd992473f14b2b91e6c82ca0","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdev: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"108864dc8cde2f267ef87d4afdafbdf79aeed6b3b869987bed36f73a753fc881","unstructured":"yes"} */ #[serde(rename = "mig.ci", default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mig_ci: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58905f00adcb0693743494bacbb80c876b59780a3a8b87adc499665dfc3e715b","unstructured":"yes"} */ #[serde(rename = "mig.gi", default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mig_gi: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_639","chunk_sha256":"e9e965f22fd7684a8a69c375b1e112fc7ccd300d85bf54162aa332b43d30619c","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"1a4b95a689470863bf7ac95490db3a51174e841b9e1925f5c6ac76df117b5e99","unstructured":"yes"} */ #[serde(rename = "mig.uuid", default, skip_serializing_if = "Option::is_none")]
    pub mig_uuid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InfinibandDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4cbb6d9aa2a2ebb2eeb97e2e55f8f51e9bdc1fca7b842d8aa78f26fc70978c46","unstructured":"unresolved"} */ /// Sub-type: physical or sriov.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nictype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"0a0124de5f7bc22019e0b79bb4fe3b83b71e73d13ca7e2e5456f9c24790da269","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d8025b5a572374213d34dc64c4348b7c2bd2c2d1b0ae571546c8691e30d439c5","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1785","chunk_sha256":"9a5160e9568334e3e3a4b42f6464ce53631d4a8fb3c162af2181d8f5915bc4f9","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"5939d5fd76ef22d503d7d11452be7c78405b08b93c57d40e85f03143000d0fcd","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwaddr: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c2760d5d0e46a2f96096122f433a262b32a12834e0c5a62199c228eb903be35","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mtu: Option<StrInt>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProxyDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4634","chunk_sha256":"2df5cd214f3543daf8d7275b8acd358ac8345a034515d4e6c04d8d8c068bf591","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"51f66725d49107fac628052e55592c175528ee7d30a654b8a4915a6dfcfb1e94","unstructured":"yes"} */ /// Required. Target the proxy connects to, e.g. `tcp:127.0.0.1:50051`.
    pub connect: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d9cc0e8c1ffca47bbfea113e325d2807d13f87a9c1b019c36ebe6a3103a2212a","unstructured":"yes"} */ /// Required. Address the proxy listens on, e.g. `unix:/run/assistant.sock`.
    pub listen: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a93ef51077b725f4bd0ac4e2485927e249a9b597e5c3b6777a0a79352627bec5","unstructured":"unresolved"} */ /// `host` (default) or `instance`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d21ee51ee18a3923c55e8064c7dfec261c5f075297fbd87be846c1ef8ab9448f","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub nat: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"390eb3a90fe46e742c703001e2ee526c5fcc19d950232836da4f43d0e95b6419","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub proxy_protocol: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb301d444d4cd6b25f67cde34c8902d6cc80ba94285f5d30ba749082200b2c00","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"928e8339de64880f3165139eb6bb3e3e61663a254a66bea1e0e5091820d20108","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aba8a8c87b7bfaf1c0a1c00fb98296b6a858c8a337354dd8f72b47e7a72c0a35","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d71ee89cf993e0d170a65a9d47e4853ebde74834c657632f1a5f3379f94d478","unstructured":"yes"} */ #[serde(
        rename = "security.uid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab07eb5c9d0ffb60ba8bfae8a2dd34be74c2ddac3f7a4e5f4110027c089b3154","unstructured":"yes"} */ #[serde(
        rename = "security.gid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_gid: Option<StrInt>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnixHotplugDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a36aa352c6622dbf151d455b877c89553c31db93deb34d43c721e8b9621a2b41","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"989813f011d41fce665ede355d5b3e2f926172bf0bd6c2a4df8e1798a52f068e","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8268a6d0db8dfc1df56452d718e701d386fd33556315ca50b6a164f044700188","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eb0eff291f28dae27b5bf25093138f7943a6133cb10c56405150e33c2e61bd1","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e43fda1de3a1b810afd4d6408d4e0ae149f6f627c83336e2183922d1d6469fc","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"23bc5ab5d1cad360fa9956f0cfafc9b6f7e82606f9f40ed6dd0d7962f9a5511d","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7c203b89dd6c5a4e55f4043d08aad7bb86d2cd1a6d7eaea77befe1cb3f3fc1d","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TpmDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11723","chunk_sha256":"a43cf6f1d8e7041d174e480d5615e993dadfe8d25fff0f331a22aa5154ddcd4c","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0573e26939825b4dc563b6e4625e2b282ff00a7364451d94cfc10189f9d5212f","unstructured":"yes"} */ /// Container TPM device path, e.g. `/dev/tpm0` (unused for VMs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"55ed544db6c692eb8dc123dabef56302195f4b184e86749ec34ec455f29b5011","unstructured":"yes"} */ /// Container resource-manager path, e.g. `/dev/tpmrm0` (unused for VMs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pathrm: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PciDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d63cb10f16d8681b688e90f5e223d9ba323287d61e2ecd7609f827d879cf0d46","unstructured":"yes"} */ /// Required. PCI address of the device, e.g. `0000:00:1f.0`.
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_60","chunk_sha256":"116c7cce223a7a884f424c307284a2e3a9d14d0b0faf12a8c40dd5ea2a5c8766","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"fa003c8e750fb44092b6d74e185b9fb383e7595d926071ec239de11731caa015","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub firmware: Option<StrBool>,
}

impl Device {
    /// The Incus `type` string for this device (the discriminator value).
    pub fn type_str(&self) -> &'static str {
        match self {
            Device::Nic(_) => "nic",
            Device::Disk(_) => "disk",
            Device::UnixChar(_) => "unix-char",
            Device::UnixBlock(_) => "unix-block",
            Device::Usb(_) => "usb",
            Device::Gpu(_) => "gpu",
            Device::Infiniband(_) => "infiniband",
            Device::Proxy(_) => "proxy",
            Device::UnixHotplug(_) => "unix-hotplug",
            Device::Tpm(_) => "tpm",
            Device::Pci(_) => "pci",
            Device::None => "none",
        }
    }

    /// Convert to Incus's `map[string]string` form (every value a string),
    /// including the `type` key. This is exactly what the REST API expects.
    pub fn to_incus_map(&self) -> BTreeMap<String, String> {
        let value = simd_json::serde::to_owned_value(self).unwrap_or_else(|_| simd_json::json!({}));
        let mut map = BTreeMap::new();
        if let Some(obj) = value.as_object() {
            for (k, v) in obj.iter() {
                let s = match v {
                    simd_json::OwnedValue::String(s) => s.to_string(),
                    other => other.to_string(),
                };
                map.insert(k.to_string(), s);
            }
        }
        map
    }

    /// Build a `Device` from an Incus device map (all-string values). The map
    /// must contain a `type` key; coercion newtypes parse the string values.
    pub fn from_incus_map(map: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let value = simd_json::serde::to_owned_value(map)?;
        Ok(simd_json::serde::from_owned_value(value)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn proxy_round_trips_through_string_map() {
        let mut map = BTreeMap::new();
        map.insert("type".into(), "proxy".into());
        map.insert("connect".into(), "tcp:127.0.0.1:50051".into());
        map.insert("listen".into(), "unix:/run/assistant.sock".into());
        map.insert("nat".into(), "true".into());
        map.insert("uid".into(), "0".into());

        let dev = Device::from_incus_map(&map).expect("parse proxy");
        match &dev {
            Device::Proxy(p) => {
                assert_eq!(p.connect, "tcp:127.0.0.1:50051");
                assert_eq!(p.nat, Some(StrBool(true)));
                assert_eq!(p.uid, Some(StrInt(0)));
            }
            other => panic!("expected proxy, got {other:?}"),
        }

        // Serialized form keeps every value a string (incl. the bool/int).
        let back = dev.to_incus_map();
        assert_eq!(back.get("type").map(String::as_str), Some("proxy"));
        assert_eq!(back.get("nat").map(String::as_str), Some("true"));
        assert_eq!(back.get("uid").map(String::as_str), Some("0"));
    }

    #[test]
    fn nic_with_dotted_keys_round_trips() {
        let mut map = BTreeMap::new();
        map.insert("type".into(), "nic".into());
        map.insert("nictype".into(), "bridged".into());
        map.insert("parent".into(), "ovsbr0".into());
        map.insert("ipv4.address".into(), "10.0.0.5".into());
        map.insert("security.mac_filtering".into(), "true".into());

        let dev = Device::from_incus_map(&map).expect("parse nic");
        match &dev {
            Device::Nic(n) => {
                assert_eq!(n.nictype.as_deref(), Some("bridged"));
                assert_eq!(n.ipv4_address.as_deref(), Some("10.0.0.5"));
                assert_eq!(n.security_mac_filtering, Some(StrBool(true)));
            }
            other => panic!("expected nic, got {other:?}"),
        }
        let back = dev.to_incus_map();
        assert_eq!(
            back.get("ipv4.address").map(String::as_str),
            Some("10.0.0.5")
        );
        assert_eq!(
            back.get("security.mac_filtering").map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn none_device_is_keyless() {
        let mut map = BTreeMap::new();
        map.insert("type".into(), "none".into());
        let dev = Device::from_incus_map(&map).expect("parse none");
        assert_eq!(dev, Device::None);
        let back = dev.to_incus_map();
        assert_eq!(back.get("type").map(String::as_str), Some("none"));
        assert_eq!(back.len(), 1);
    }

    /// The schemars-derived `NamedDevice` schema must expose the device union as
    /// a `FieldType::OneOf` with one branch per device type.
    #[test]
    fn named_device_renders_device_as_oneof_union() {
        use op_state_store::FieldType;
        let root = serde_json::to_value(schemars::schema_for!(NamedDevice)).unwrap();
        let schema = crate::state_plugins::schemars_adapter::plugin_schema_from_json(
            "named_device",
            "1.0.0",
            "test",
            &root,
        );
        let device = &schema
            .fields
            .get("device")
            .expect("device field")
            .field_type;
        match device {
            FieldType::OneOf(branches) => {
                assert_eq!(branches.len(), 12, "one branch per device type");
                let mut tags = std::collections::BTreeSet::new();
                for branch in branches {
                    let FieldType::Object(fields) = branch else {
                        panic!("typed object branch");
                    };
                    let tag = &fields["type"];
                    assert!(tag.required, "native discriminant is required");
                    let FieldType::Enum(values) = &tag.field_type else {
                        panic!("string const must remain a single enum");
                    };
                    assert_eq!(values.len(), 1);
                    assert!(tags.insert(values[0].clone()));
                }
                assert!(tags.contains("proxy") && tags.contains("none"));
            }
            other => panic!("expected OneOf union, got {other:?}"),
        }
        for valid in [
            serde_json::json!({"name":"eth0","device":{"type":"nic","nictype":"bridged","parent":"ovsbr0"}}),
            serde_json::json!({"name":"gone","device":{"type":"none"}}),
        ] {
            assert!(
                schema
                    .validate(&simd_json::serde::to_owned_value(valid).unwrap())
                    .valid
            );
        }
        for invalid in [
            serde_json::json!({"name":"eth0","device":{"parent":"ovsbr0"}}),
            serde_json::json!({"name":"eth0","device":{"type":"invented-device"}}),
        ] {
            assert!(
                !schema
                    .validate(&simd_json::serde::to_owned_value(invalid).unwrap())
                    .valid
            );
        }
        let other =
            op_blob::adapter::try_plugin_schema_from_json("named_device", "1.0.0", "test", &root)
                .unwrap();
        assert_eq!(
            serde_json::to_value(&other.fields["device"].field_type).unwrap(),
            serde_json::to_value(device).unwrap()
        );
        let original = serde_json::to_value(schemars::schema_for!(NamedDevice)).unwrap();
        assert_eq!(
            root, original,
            "producer normalization cannot mutate authored schema"
        );
    }
}
