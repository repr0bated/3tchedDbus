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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"172d464853ed31a3e9a4dfc76361ff7823f6303fa8e7b7556824a09482b7a286","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Incus device name (the map key, e.g. `"eth0"`, `"grpc-socket"`).
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cce783e8e7fe676a244d97733f36d6f4f9e099b0815fc38030750790c6abb76c","st":[65,910,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// The typed device definition.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"39f8c5a50da7f422948ed690990a358b28a72f5557199857f96b8203eed2a3c5","st":[19,980,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Sub-type when not using a managed network: bridged, macvlan, sriov,
    /// physical, ipvlan, p2p, routed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nictype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad9fdce053fe52936ca1a1e0579b1f5261334237ac6d1e34bb4e81ad0dbe9fb8","st":[57,880,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29a0d6edbae44a5a72cd82da55d260b435fa86b897de1ef2e5f4558a257771e4","st":[57,760,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49dc8041e57129cf37c9acfa1be8ed676221194dcb34f31d77dac453fea2f19d","st":[57,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9aa7d405fa3e2626c93bf86de26e4678aa356c0f39124bc3db9a11be22c59730","st":[34,980,3],"unstructured":"yes","semantic_type_hint":"mac_address"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwaddr: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22f4b715480a795b796ffbda75f132633f7560558140a517626c0e00a1066a8c","st":[28,950,3],"unstructured":"yes","semantic_type_hint":"hostname"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7caf8012623abec1a4bccd3a80afb81152a8dac69650faa87861ab6b10526eea","st":[62,540,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mtu: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9726fb04f69581816a586c36f770d1c0f61eb7303ebcc60b5ccd9906783ebcf","st":[29,270,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "boot.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub boot_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a8ee355ed1f1d4d696535a8ec92f5c355bf2751ff35968ba9e6bb7d1393663f","st":[41,210,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub vlan: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"73a8389b13b6ea14760692b654168cdb0a4fcdc31914b6f2514fb21d1d1490fb","st":[1,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "vlan.tagged",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub vlan_tagged: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"34691d8e3d047ff9cfe926fc4ab9fbfc3194e20c3daabe0122068d0d4d3cbae3","st":[66,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16202e8f4f3ecd783adfed0b1b92c3f6bece698aa10ec2fd40415fd9c4d6654a","st":[31,960,1],"unstructured":"yes","semantic_type_hint":"ip_address"} */ #[serde(
        rename = "ipv4.address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab77668df20fc6afa28c72fb868dfcb8cdf9f8357fa2fd83141623b34c6f23eb","st":[31,930,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ #[serde(
        rename = "ipv4.gateway",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e4354675981e00abf310eeaf8581c64fe81ee526f840b39fd4c6265e3da88eab","st":[66,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ipv4.routes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_routes: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbd2ced12f385aa96eeb95368e752826a98d47456726ad746e52a250e5bd5eae","st":[39,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ipv4.host_address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_host_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7dcda5a25f90257b9f50003a92d4ecce7e6e67c2dada0861da8b1b2d134fb2d5","st":[66,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ipv4.host_tables",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_host_tables: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be33205054c8e55826c552c131171dec0e9e00ce54cf8f9ff8bfeb805db7944b","st":[31,960,1],"unstructured":"yes","semantic_type_hint":"ip_address"} */ #[serde(
        rename = "ipv6.address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"910548e21bb1b51dd5864bc4f8d7729b23a15eda378a9c8d844d066c21ff60a1","st":[31,950,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ #[serde(
        rename = "ipv6.gateway",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e99816e4cbf7d504e36f02017f84e54245b52c0335196e6a84e8f179d987f086","st":[66,380,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ipv6.routes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_routes: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_531","chunk_sha256":"f931926fbc37d240d16a8902f6ff8084c7eac78fdacfd1f160e1fd51100176ef","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"bd5152cf1144a6d8193ded8ba0da801983c3c46e8eaf97429c5ab14e091084e8","st":[36,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.egress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_egress: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"17b7284512075b7cf8cfd3a5a64eb200f6573758b88f6a6d7c7ff78ff13d8653","st":[36,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.ingress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_ingress: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"126e80783c90f04918a341d3e58d4ee96080c0bc41599ebff61e0e9d9b2c99f8","st":[36,360,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.max",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_max: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"56489f9aa959d9a0c22e1824200ce0f1dab1ba7cf64a4cdf562b51177e4be659","st":[70,240,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub limits_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"83429d023bb80b23a207fe56d1e7d8382eea6fcbd9ee00d63f68254970d49d17","st":[8,650,3],"unstructured":"yes","semantic_type_hint":"count"} */ #[serde(
        rename = "queue.tx.length",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub queue_tx_length: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29d555248b86734829e161c0d7e89922c53651712a0a0980c26e69d9c5c8431b","st":[70,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "io.bus", default, skip_serializing_if = "Option::is_none")]
    pub io_bus: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eebb41f31a518ac355aa181b63d3d99c55b7ce8aa61ca4af935622fe9c720d46","st":[70,370,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gvrp: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b55463bf282e045575f24850a1f5eb39561eeb93c13d09ef04308d881212104","st":[70,420,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub connected: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e680c6d804b324b308c86a4ac802912d59fecb0ba95df3f334e944b86145af51","st":[70,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceleration: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e496f89464591e60946321419560c97d8ba6c6972ad123cd8ea5830da2c94528","st":[57,420,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f178e076a7cfcb35a64b4e3112d98ece6906f37bfdc6f5169fe9ccfa3fb3951","st":[57,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da89c5a101591e759548a0373ba21ba4107cef32bd76e33a0f1d6c7193b8443c","st":[24,390,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0a46574d34e56a0769242ec316d800c87d36bf4ccb6fee400b3e63f25fe296a9","st":[24,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"69d7e00fe4dbb889243695a39431dc4e051b38ee0032b613c0509272986dd9fd","st":[1,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.mac_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_mac_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2cfaf7cfddbed092ccc9a4133da5dfaa978ced35a1a0d77278ecb15cc5adbb9b","st":[1,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.ipv4_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_ipv4_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"500a909aa238975c917dbd7c1c2d66a52ead9f48f0be519b7a920b0aa6b609f1","st":[1,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.ipv6_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_ipv6_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5cab3e7235b9b348a97b66a6f44d94275d6817291d569f790744898f845a5ab2","st":[1,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.port_isolation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_port_isolation: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9209ee31a619e395b1d5600e56b8587f6134a569fab6903b73051e974efa377e","st":[70,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.acls",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub security_acls: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DiskDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2308e821f26ea520be3c883c043f1897bde2ae3b8788983c79fff1467091768d","st":[22,900,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"896f1e433d8d8c8f47c82c5cdd39a6c3233ad32ca3fef9cc688c5cd85c77de40","st":[22,360,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","decisions":{"direct_pii":[990,2400],"linkable_pii":[990,2400],"secret":[970,2470]},"ip":[10,990],"pii":[40,970]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"4efd6b9259c060a3097654456134b1e6e7f03ab05a2fe16a32e17d8262f9110d","st":[26,910,3],"unstructured":"unresolved","semantic_type_hint":"hash_digest"} */ /// Host-side mount-identity token for `source`: the first 16 hex chars of
    /// `sha256("dev:ino")` captured by the bridge observer, or `"-"` when the
    /// path was unstatable. Graph-asserts the mount-not-copy invariant (two
    /// devices mounting the same object share the token; a copy gets a new
    /// one) without exposing raw host inode numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_identity: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecd7f790bb061c726a167852f84df1ced974e50abda56649ba198b00362d2152","st":[57,760,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d7091e537f1c79b27d332e7b95055b1cf6303fc444610eb6e9e53918fc76cf89","st":[1,770,3],"unstructured":"unresolved","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub readonly: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"95ca8d96e1d5cdce014771e1edcb50460f5968574bf59bccbda207dd3a2bdc41","st":[1,730,3],"unstructured":"yes","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9371f646f027560892a32adc86babb81f126ef495db5826f86c91580ae2219d0","st":[1,540,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub recursive: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e12733084571af2b5d4698ca0c493770ce48affd4937387be150fe2575dcb9e0","st":[70,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub shift: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9397135166d329f1266ed369249e4339a0c907824ca5878800c8601b84a6de7f","st":[62,940,3],"unstructured":"yes","semantic_type_hint":"size"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61f89d5cc14edeb6430f298fe9d8aa0c0fc8cf369fb595f402020e88f1f991fa","st":[62,570,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "size.state",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub size_state: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1922540e4b2f8a87723755e7ed95216ef48bb581530837dfb3cc1a2a97a3a608","st":[29,380,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "boot.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub boot_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd27fc870de99f2e291c922822791e7dffc5313d37cc0e7bbe9ac7d399660421","st":[36,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.read",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_read: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"223591a81919edbf3b03f2761c92199e0117d5bcf292f8e7ba25696aa02d19ac","st":[36,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.write",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_write: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f304ab291b4dc961d708a67df9902fb509d5346c620f99bebf8835789566cc7f","st":[36,340,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.max",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_max: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"76edbaa0ba1ab4f60b8c9907ba27a70f32c54350418493f8cc8bd8121f13ee3a","st":[66,540,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "io.bus", default, skip_serializing_if = "Option::is_none")]
    pub io_bus: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a8728d68897ec79eda4d72609d990d0a3c0ac6bc8ea738e19fcf42ca5c2a89ab","st":[70,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "io.cache", default, skip_serializing_if = "Option::is_none")]
    pub io_cache: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fab9349c608011aed178fc5207d31d854dd807676e110543ffd5922fb9ff1829","st":[66,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagation: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ca1588d1027f6576e20105bf01d9a91d8c9ef180dd4a2665dc5f36341420558","st":[66,750,3],"unstructured":"yes","semantic_type_hint":"text"} */ #[serde(
        rename = "raw.mount.options",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub raw_mount_options: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2aa9939133745edcf603beecf6cd01c1be6cacc305717e372e1b92e205b1c9cb","st":[57,390,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ceph.cluster_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ceph_cluster_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32d1f432f25ceb564aa5ffc220bdeb0d41957f7b819710865e44f054a5bb6bd3","st":[73,800,3],"unstructured":"yes","semantic_type_hint":"username"} */ #[serde(
        rename = "ceph.user_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ceph_user_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"071fa721cbbe4c0f7e1f04ef0d0a08b83edbc1906f91cc24fb78c1129ff0d05e","st":[57,690,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wwn: Option<String>,
}

/// Shared by `unix-char` and `unix-block` (identical key set).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnixDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88b94058fe28fa076969e37f2841cb7b972993318392a73dfa6562df0b801415","st":[22,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"060e54fed8fd518a323755a19dc7c085ae41d4aa53ac95feb072335e597d027d","st":[22,910,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58514ca1789140a1deb739a63f9baff7f8b0a322213bf850e9c177e54abb2a47","st":[72,840,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd644eb17416878c3eb3c4b59874885400d43d1915f1868e667514c8df26faff","st":[24,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"38d0fde0d85f146e6810ab7d849b2151e085afbae8d968d81be1f2463ada7116","st":[70,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"659f935d0b947a79d2d2420e4d59897e50d5366f8835f8f1fc244bb9ff2c9d5d","st":[41,330,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub major: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f1742d37f877b4f9732b5cd2f5b22673ecfb577789ec71d602db11d67c8d702","st":[41,260,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub minor: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2a3c355101cff8577620ccc72338f286081c9a6d5e65500f54002f9c1a3c7971","st":[1,420,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UsbDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_1054","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":820,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"27220c4da0b7ad7f477f1f308e18fc545d248203ca47366f4a303b67698438c2","st":[24,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"36993ce6d510d9bcebfac33a24bb1ace247ecbba53a81d1929cf4e7874c8995b","st":[57,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4007ed19634dd8fe0170ed8cd3d474177eedcf425ab6701bbc977a641e33003d","st":[29,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub busnum: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2889a3215cd1b93efcc7763637be23201e36cd15e108b1115a4b7526c93aae68","st":[57,650,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub devnum: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12032","chunk_sha256":"8d30dcda30f167f7609e982c973c8ee66b24a6661c0843a5027209731ed00620","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":800,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"9749c66527fb430dab78abca20e5f180a02da98dbb6f9090c0e301d70d715c05","st":[57,740,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1818","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":640,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"e89e89e16288098273299fe84b29cea9840b42dbff4e555af51d025829b34641","st":[72,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44df41677e189a4eaef1670e72d93771c4c0fc1168594bac989c803115e87f48","st":[24,420,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"37959516db567bd3df6f93bf39c1856b03e85a3d27ec90a0233a3d82fffa483d","st":[66,510,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"671d5863c888039fab8a0ed568731024a7350350caae78ef6323f633380a3044","st":[70,410,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GpuDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6768d335a8958418321264e3c1006be94ebc558bde529af4ce4b63c55e44e7b9","st":[19,1000,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Sub-type: physical (default), mdev, mig, sriov.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gputype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2632","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b42851988c5b2a9dcb1e2cecd0d81a4bb1eb43510051accdba4082ec125fcbec","st":[57,810,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a66ad2f4276b81bbdd27e3672858e5521ff010ffdf63f1b150cb391b9b2828c5","st":[57,710,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"255423bb07661ed0ddcdb4e240e20998ea138b7caf44d792455941f3785a3573","st":[57,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54a4134e791f715f50f188d97fd4a308ba5b4b39d1fa1e1fe8352ae7e22afa84","st":[24,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f73084f94d5eac8dadf6190eafe8fd34a911de94ada9c76a7512cbe2130f7340","st":[72,700,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"612db6022dfc0ecce8752033a1621cd2ef6471d72e9aef50c9c798778766e102","st":[24,400,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"43e4a88f5ef92331244ca8e9291bf3476305a8ac99d984174659e4fbc79a4489","st":[66,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ad138b4b20d5740522c320446473302adcd6a3c321e69c03b18b530ed1452d1e","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdev: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e22e152513c1ba5e7cc5c9f2cb79c42c0e14898578fcd13fca2a27ac01a886b","st":[29,250,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "mig.ci", default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mig_ci: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eefd2959cc8da59bcbe3f40e26a6b00c2dc2744b049f69ed934876a86d8817c8","st":[29,240,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "mig.gi", default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mig_gi: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_639","chunk_sha256":"e9e965f22fd7684a8a69c375b1e112fc7ccd300d85bf54162aa332b43d30619c","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d1acc6b09b159ecad9f11b7b95b403bda320a5cdefa14c9f9034958502caac4b","st":[74,650,3],"unstructured":"yes","semantic_type_hint":"uuid"} */ #[serde(rename = "mig.uuid", default, skip_serializing_if = "Option::is_none")]
    pub mig_uuid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InfinibandDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"abd76d167472c49036f473551e444f7bb397947290c64042345e74931d2b5d30","st":[19,1000,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Sub-type: physical or sriov.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nictype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"c128cc8561862bb290c5195d2cf4ffc8ad4a7f603a0757d25c153058a4b736e6","st":[57,770,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a9d167fc5d0b005e7c9b4424cc220ae91f7cb01d05aefb98af64496e0d34b820","st":[57,730,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1785","chunk_sha256":"9a5160e9568334e3e3a4b42f6464ce53631d4a8fb3c162af2181d8f5915bc4f9","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"1c870025a392b23c28cf6505dbdc847546f6d7506166ef3dd711fcf0a4187448","st":[34,900,3],"unstructured":"yes","semantic_type_hint":"mac_address"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwaddr: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b64dc1da9630598da484497a20b83cb36f40ad44124319fd3ff2fc4dddfb5ec","st":[62,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mtu: Option<StrInt>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProxyDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4634","chunk_sha256":"2df5cd214f3543daf8d7275b8acd358ac8345a034515d4e6c04d8d8c068bf591","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"3a6a9eee31777a11b2f53c4624c8f6a127fdaabe7ee3a726664a7cb354755b1a","st":[71,810,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Required. Target the proxy connects to, e.g. `tcp:127.0.0.1:50051`.
    pub connect: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"611527885e198a4897c027625bab44dde3bde1e5b57ab8ddd557944c76c5fab2","st":[71,730,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Required. Address the proxy listens on, e.g. `unix:/run/assistant.sock`.
    pub listen: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ed36bc39cd4fb4366e9ea3811185930d7123fb1c76c993413f4c0e34ce120ce0","st":[66,430,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ /// `host` (default) or `instance`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c0515de237a1a689208d3a5df78901275b530623f11300c0de5ebd8c909bd7df","st":[66,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub nat: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f1eb0ba6af756a3aad34f2e9f7a3a8c230085d6365009d93b8fbf5e0340e25bd","st":[66,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub proxy_protocol: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c6fa560f0edf12f3a04b5b8d7ffb2834335cae45aff31026941beaa92de3bf5","st":[72,800,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccdbcbcba8181fdd50bf3b699c4f613a52a63b1dcde2227bc929020ca6188739","st":[70,390,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"34b93c47b992b23ef263517e6cabb110e5547149c56443d3ec1859a0f2cb821e","st":[70,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e0139f24da2fc351adde5bcbb72877fde931340a68346e1381656729e9f4b6a","st":[72,820,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(
        rename = "security.uid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6d3dc482c9e64d336e028fa929840294b479c486a221b1a5e1f5f733a55d86e","st":[24,330,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.gid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_gid: Option<StrInt>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnixHotplugDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a405b3a2945f0f806b07d2f6ab1e9981bd02aafb66184868746f5a31b63f8dbf","st":[24,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e50973e4d919a184f28d9973608eb48da2cdadc348f9a5a76ab9169606b8b626","st":[24,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12081d68fb6cd38d7915279065331b8851bf31d122e69a2a4305ec78bc5a6063","st":[57,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"472507a3e7411640bc58d43aac1f3a16fc5e18050b221715956b36e847936c95","st":[72,760,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7ceb097e8dd16db200ce59d5c6703ca180b9d8dbe301998bc9c548a991af1df","st":[70,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a07568c630773b13b5e25d97377fa6e590de7964311d1a83e0420644ebaa6a8","st":[70,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58c2f6bf65e4f04dd6949416d427115fee327f13a24c661b905c98cb34660abf","st":[70,640,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TpmDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11723","chunk_sha256":"a43cf6f1d8e7041d174e480d5615e993dadfe8d25fff0f331a22aa5154ddcd4c","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c279d5683989386d025af5ec5d85f1c03c1d69f79700439a311af5eaef2e1a25","st":[22,1000,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Container TPM device path, e.g. `/dev/tpm0` (unused for VMs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a264e2b26dab67ccb6f3d10f2d4831e6520cd9bad5e963a9167d621fcaa2bd5f","st":[22,1000,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Container resource-manager path, e.g. `/dev/tpmrm0` (unused for VMs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pathrm: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PciDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"405c13f5d10d3810a8f913388c6be61668bec67d130e5d7a7d04d8e466e48076","st":[57,760,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Required. PCI address of the device, e.g. `0000:00:1f.0`.
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_60","chunk_sha256":"116c7cce223a7a884f424c307284a2e3a9d14d0b0faf12a8c40dd5ea2a5c8766","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"977901f60b3dfa40a8e52b48576631447e88b75e54051368825601899cf684c7","st":[70,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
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
