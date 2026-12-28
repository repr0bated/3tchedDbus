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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b193ad38a81c3458a826c047eac61f73f15b7781b9a8cda1ac93e20bf3d676e6","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Incus device name (the map key, e.g. `"eth0"`, `"grpc-socket"`).
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"629a934034aec064bdc79111488004002202c7bb68824fef14319f18a9c66c43","st":[65,910,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// The typed device definition.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fec0229c8c5a80865917fdba3c4b93638f630add5284ecc1ad19c03e08dd973d","st":[19,980,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Sub-type when not using a managed network: bridged, macvlan, sriov,
    /// physical, ipvlan, p2p, routed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nictype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0c26040c11b781d1408774a7de5496fb9cd6beb115de3ff488056dc88cd34c6","st":[57,880,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c569aae418d67eddf5c6aa7ba83c8d1947b7c0a6da0b41be225487b432ad8e15","st":[57,760,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a621dca7c8a2ac753392d946034379cfb791def4c23c344c38351d4f1287933","st":[57,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c703eb9cb2b7bd9e6ed53e56c2933358f89e8cf54c353bd71586406f3520c886","st":[34,980,3],"unstructured":"yes","semantic_type_hint":"mac_address"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwaddr: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ff4eaf6696ee5c776445cdb817648a3469d8bfe209a790a734c5c4ae32097cd","st":[28,950,3],"unstructured":"yes","semantic_type_hint":"hostname"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"725b0882fc88ed6d1118fd5a05ce96487e68738942a35ad6c588adaf32f4abb1","st":[62,540,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mtu: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2635ae4627150a08362c69fcba5929a78ecdd887fcc380d0d872f08ab3f0104e","st":[29,270,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "boot.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub boot_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e70fbe7ea95e82093c970bbce5bae70e57e439db64953f39988ea270baab8da8","st":[41,210,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub vlan: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9c1079d4d6c90253aaffeba78660fc0f47b27abfd722640cdb4934077da6a9e","st":[1,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "vlan.tagged",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub vlan_tagged: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c30930139caef91332637879c8edf3661b418011f30af16785c5cfc77f2d5286","st":[66,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2073de245a476e53cc1d8836f01b7569f389e7c084d744b8a7cafae3cf509be","st":[31,960,1],"unstructured":"yes","semantic_type_hint":"ip_address"} */ #[serde(
        rename = "ipv4.address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f3ddc2e5f216615ba826cf6a0752be27eaf25f004c73926b60a6974ff13e2c2d","st":[31,930,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ #[serde(
        rename = "ipv4.gateway",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"15bf62a6ca7843224b03d818785c8a7a9ac008f13323dd2ecdbf18f2edf5abae","st":[66,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ipv4.routes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_routes: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"854adc5f08b5cb4da7b9f8f85637aeaec21a463d1c0c08cf37bb3ce73faa883f","st":[39,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ipv4.host_address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_host_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f0728f222be3b03311879272e6ca7130f9114c540937413ed44a6b98033c3526","st":[66,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ipv4.host_tables",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_host_tables: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08a10858200ebd7d43722724c2b714bc7c2fe3b1dc3881521ed1517fb717f402","st":[31,960,1],"unstructured":"yes","semantic_type_hint":"ip_address"} */ #[serde(
        rename = "ipv6.address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"84a47e4e2474a3c0c3f94008d60a015a6631b9dfe058ee8af6162d83816bb63c","st":[31,950,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ #[serde(
        rename = "ipv6.gateway",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8fb8a0d7300848d79c9fd7e97d68acd2bede0a579dfe11e48550c1a3b446eab8","st":[66,380,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ipv6.routes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_routes: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_531","chunk_sha256":"f931926fbc37d240d16a8902f6ff8084c7eac78fdacfd1f160e1fd51100176ef","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"705d2bc1690336b0f44e20a690d127a1dfa0f8ae31e9fabb2b24ac847d5fb9c7","st":[36,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.egress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_egress: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"76f9fe62535ad6b894f6831895bc6a0ae21c201bd02e4800621c0dbac6d7c692","st":[36,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.ingress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_ingress: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9b2ff9fb7b6df008deff36cc417e4ae5a531866331cde9cf11c202c6aa9f8564","st":[36,360,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.max",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_max: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"30ce3cf1509703af1d947bf71b0aa99a2b05c8b00744c7012513b7fd50c48954","st":[70,240,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub limits_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"316c8b1d4c3b05cad941f9303b0efe3d06d7b6d848db42310d7d7c6ff5c471e9","st":[8,650,3],"unstructured":"yes","semantic_type_hint":"count"} */ #[serde(
        rename = "queue.tx.length",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub queue_tx_length: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8887db26ede1a6286a3e9ed48b6a6347f176f93e977189351195b596423d6103","st":[70,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "io.bus", default, skip_serializing_if = "Option::is_none")]
    pub io_bus: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6d6d32d5a3ebb06c7e5a094d613d325f8283331205ace218dd8df002467fbb95","st":[70,370,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gvrp: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eeca0dd7d347a2f209e34840c0d505e69c5d678919490cdacb0b28236c349b66","st":[70,420,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub connected: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"591d4305ffd7f4e215ee6444c06457c2db9ad6f1ec155e17eeffccfa0e6e26da","st":[70,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceleration: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e2ec83f000d67bfb111e89f7f1d1c130423213e08ba5a52257ad817d1d53af50","st":[57,420,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"796fa83f2f45b6d950bb0323372d2bb5e03fd9e78207a74dfcaf257ff9f4ad30","st":[57,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb63aa1d6339de31d0f7981bbd63eadd245c614b67c9684ad75b437d1db6030a","st":[24,390,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"98bcef1f4202cc1a98cdfcd5649a6633b052f536494e159b4ce3302ef106dcd7","st":[24,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e498c0fb2bc996eae5ef1db9ca3dd88cbabbfae11489a7746e3b606d5c785ffa","st":[1,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.mac_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_mac_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"75046553925429989e2be960dd62e2266c836964c3f69c4c765bcd0d5dce6705","st":[1,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.ipv4_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_ipv4_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"74bf4c5085c9863fbfe0f01a386eb89e265514574fee954f8a137b4b34310bf7","st":[1,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.ipv6_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_ipv6_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"679993f77ae7e5cdd0c828faf54c7a49d91b9031b53ac72288386c85e82dd13d","st":[1,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.port_isolation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_port_isolation: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"045d5356197e4f0317ad52e97d68b04683eec227be1fe77add1beb402782a05f","st":[70,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.acls",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub security_acls: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DiskDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52987fe0bb5a4ddd1295a409335ba2b73a6adcd3bf0a05c30c19a000368d722a","st":[22,900,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb47598ed6bd0bc7a7d3874ffe0e19d4fadb2e829d8c43608a58ceb1446f0e52","st":[22,360,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","decisions":{"direct_pii":[990,2400],"linkable_pii":[990,2400],"secret":[970,2470]},"ip":[10,990],"pii":[40,970]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"b6954fcff856c7750eabd43309c7a2acbcca18c7d9576aabaa05a02a9a810c7e","st":[26,910,3],"unstructured":"unresolved","semantic_type_hint":"hash_digest"} */ /// Host-side mount-identity token for `source`: the first 16 hex chars of
    /// `sha256("dev:ino")` captured by the bridge observer, or `"-"` when the
    /// path was unstatable. Graph-asserts the mount-not-copy invariant (two
    /// devices mounting the same object share the token; a copy gets a new
    /// one) without exposing raw host inode numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_identity: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c61512b5ad7f98d3a8ccf44a84acb45ee26ddd51fad20bc9e5b2971c6b1f1271","st":[57,760,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c1a275094330dc9d42508bcd0e2af32c913813fbda55dd27f0c12d4b43d170a8","st":[1,770,3],"unstructured":"unresolved","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub readonly: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"db2b30841397bf081326a226800f951245acb00def1f8bf9dfcce381f27e919a","st":[1,730,3],"unstructured":"yes","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa7757e532f62e9d02a5c0220422af5e2f9e6e1a043f7325a172f868727e627f","st":[1,540,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub recursive: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b90d54bb5311b8b073b8fe8804113958ed88ac849f3524c55d008c749b5ee143","st":[70,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub shift: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58e9165a755271d0ddd870203619240c11c45d7bfe19e3ae28cf259b118b15e1","st":[62,940,3],"unstructured":"yes","semantic_type_hint":"size"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e560a61626a5da699e953b04cbcc2adbd1fa56399dab4dfcff8fec88712bbdd8","st":[62,570,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "size.state",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub size_state: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1f7d4d975db48afa95745bdb974d4b0aa5f3d2590518cf7720390a57f54a4a39","st":[29,380,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "boot.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub boot_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4078bfc005fde99053a7ea4cee53cb286526d7ef33690b8a7de5d268351d1f6d","st":[36,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.read",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_read: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef1432a0dbe5e7d4316ebe2427bcf0d545e28fa9670207d4dfe28e8d30bcb3e4","st":[36,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.write",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_write: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f488772b0badfc69e6ae355395d4c0c28c6d6108f538e4e252be7775d44f45d","st":[36,340,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "limits.max",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_max: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"346e79cc2760f3751712717409b380513a278e97724253cdcb6de03a27029df4","st":[66,540,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "io.bus", default, skip_serializing_if = "Option::is_none")]
    pub io_bus: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"287b0967c8c9ed83ada25f32e0de875597036c0e84608ed6f135ca04fab56f4e","st":[70,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "io.cache", default, skip_serializing_if = "Option::is_none")]
    pub io_cache: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a4ea24e3cc906c6ee03a550390b41fe3004bc94d4188028b07f66557ad965329","st":[66,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagation: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cf372911378cb3a9bcf713d1c1f313ddbc07896fa46cfe916e94a3c298f271ba","st":[66,750,3],"unstructured":"yes","semantic_type_hint":"text"} */ #[serde(
        rename = "raw.mount.options",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub raw_mount_options: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72593e12b790c8a4737ff17eec6f29524a266ca5e74f4de3deec02c7627fce58","st":[57,390,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "ceph.cluster_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ceph_cluster_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"459031a355ede5468e2f0fd88a398774246202267d1d6f80fee597911a6d0630","st":[73,800,3],"unstructured":"yes","semantic_type_hint":"username"} */ #[serde(
        rename = "ceph.user_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ceph_user_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f301e5248fb03cf46242cce8eca09bd8e11dd821d2a13bd5dc6c8367c7ed02fe","st":[57,690,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wwn: Option<String>,
}

/// Shared by `unix-char` and `unix-block` (identical key set).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnixDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c81f66b835593f14b9bfb3dbb24cfcb3bbe8a5a2c0d6ebe114a2795987488946","st":[22,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b8b05f3735569d6304b0ad14db55966f5e0901d8ccd9e832d65a6b0abe2fd33","st":[22,910,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c325d1462a0b07f84ac993276985fc495f9edde1aac3709d672e299f775ccc78","st":[72,840,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"665ce15ee219c886ae60848828c372e723530a8712bdac7655041f496a9ef1e9","st":[24,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b921c67f458964a6e37e226695824315ebb46c79506c0e494932d8d0824fdee1","st":[70,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c059efdf2ffe624caac209b3edbc8cb85d9244325533f4406e46db40399f6afd","st":[41,330,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub major: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1910100a2681ddb51131f9cee25a8c5420dc3d43ddd153fe5af08a691dfac5de","st":[41,260,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub minor: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"74268528a1627a44fef2767fd0313cef52f31bdc55a556e52d2629faf22854e7","st":[1,420,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UsbDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_1054","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":820,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"fef29304081b0d7b52087539564b92b2f3d7c56e1711676f0b63c754c6e5c3ac","st":[24,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"45160697cf3d61fb407bd0a8a760143d7f8af5758c0fe6c482556c05e3329354","st":[57,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99eaff9b659eb5dd7f7468b044395adf0bfc0cce5cca5bd4028077f1782e38b4","st":[29,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub busnum: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a68534daa19dbb16527b3eb8ce2a2aee3cfae2ab8a23d28732dae966e2574e49","st":[57,650,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub devnum: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12032","chunk_sha256":"8d30dcda30f167f7609e982c973c8ee66b24a6661c0843a5027209731ed00620","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":800,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"2de5dcf49db9f483d8ac8fb928a6c4cc5ba0d2854534db9a6726cab9d5d986a6","st":[57,740,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1818","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":640,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"71089b8fd5a7c08bd35dde88956825a432936792f33d010112e217f08d692022","st":[72,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0fbb65aeb89ad57f47580c5c69a5d55abb5a26ca9094732bc7ec2d59f4422b3","st":[24,420,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab1a6a69a62dcc813ab80514691f53fd295080c5797563aacc2bed0044397599","st":[66,510,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54689064a3bfe9f840c69e6f97c094ef603ceac53d0827d3e8c7eee19ea35889","st":[70,410,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GpuDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7af2eb8dbe152c120bfe683d8e59ee01811e5694a61ec276572361c4dfd3ef22","st":[19,1000,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Sub-type: physical (default), mdev, mig, sriov.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gputype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2632","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"55139f25eccbfe96d497420ecf2cc3e01505719f7af256d0866e9752b012fbf1","st":[57,810,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1997cc251d3ab323abd552c702dd69bb3d5441840bd2799ac4d677a34a87a47b","st":[57,710,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6b62c95f1d431eda2cfc1957e1f748a6618bd76a7cb2e96cd69246c8e798ac82","st":[57,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6fc5b432f6e2fba151426e56b915a47605988b6e507c2dda0c735791d7d5e03","st":[24,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"828d2d723e078956482e0026e69ccd4e8683392493269210d4c7c32597dc6a27","st":[72,700,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d9861d6554699e9fbd5792b5061216040e7cb4f3fc8fe930958a5d0665df71b","st":[24,400,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b0d6a3b162ef0a596075e70f93f4cf96b1775e3028b744a955df9d20098efa4e","st":[66,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bd910943e377afd6915847c3044ca9ca5eebeaa52eb4612bcb2a86bd6cf291c9","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdev: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdf5bc45ad8d213fafc1c12843a0fa14cb02afebb6dae9927d28a723551219f6","st":[29,250,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "mig.ci", default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mig_ci: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64f92df62a1696bb84d33910d9b5c71cbbd20fe50b86b4c16de47e1c929a6edc","st":[29,240,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "mig.gi", default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mig_gi: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_639","chunk_sha256":"e9e965f22fd7684a8a69c375b1e112fc7ccd300d85bf54162aa332b43d30619c","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"ac6b6ec577d5537b85bfa09a88e7164b6c975e8158dc7c1f6d6ee4f75c40d751","st":[74,650,3],"unstructured":"yes","semantic_type_hint":"uuid"} */ #[serde(rename = "mig.uuid", default, skip_serializing_if = "Option::is_none")]
    pub mig_uuid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InfinibandDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a5994dce437dd09b27e00697386a0f94c56f2a15ec1bfbfc681134b171859093","st":[19,1000,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Sub-type: physical or sriov.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nictype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"56fcf5533dc7a914a528f9414ea0a46b633c317a4ba7166f17fa16ae4d32bba7","st":[57,770,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a40a06571fd2ba6eeac4f3427c464855031a980c531b5bde2c3ee0c14cfe91da","st":[57,730,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1785","chunk_sha256":"9a5160e9568334e3e3a4b42f6464ce53631d4a8fb3c162af2181d8f5915bc4f9","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"48b9159487d32bf4261b92d3f3f173c17ff6ce7a822e3a2538ba7e792d5fa02f","st":[34,900,3],"unstructured":"yes","semantic_type_hint":"mac_address"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwaddr: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7958d6bfdf7d8e9b813f29cf18e7d053a224a4c0091994b96eca149bc829e56a","st":[62,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mtu: Option<StrInt>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProxyDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4634","chunk_sha256":"2df5cd214f3543daf8d7275b8acd358ac8345a034515d4e6c04d8d8c068bf591","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1d0237136810e517dff2bae46e0ac179ff0858e1ee085659ecce8fb07cbccf41","st":[71,810,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Required. Target the proxy connects to, e.g. `tcp:127.0.0.1:50051`.
    pub connect: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b85c3f01d05f00e84cb924a2f75c6ea02177daf2154fa8c22af497c503fc09a","st":[71,730,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Required. Address the proxy listens on, e.g. `unix:/run/assistant.sock`.
    pub listen: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"304ca22e7d7a2f2470fd3a09ba2788617c717675d38c71047273c5f1ac6668c9","st":[66,430,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ /// `host` (default) or `instance`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"806f0596d91226709c986d52bf047f444833e535e88e32c0637b22881ea0c85f","st":[66,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub nat: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ef18c17934027ea94c85df3930a5afb156cec5bc9dda43bab38f87e568f55760","st":[66,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub proxy_protocol: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44df9b4c496818ae92c2a6092294bfc03b28a325be92057ed48dd3cc45a885cc","st":[72,800,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"612ac26db40950c4ee2c741d64b25f5460e866054d8cf533f534c26173e98d9b","st":[70,390,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2b4e13586ca57b72c2abad94f391e862cdf6e4e1598e5fd980b6c6238671bb68","st":[70,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d384c4489a4f461904cfb0a3c9a8960819f055f73e3f24c52acb10a64c9f5b3","st":[72,820,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(
        rename = "security.uid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6c05df3afe8856f0114ed5a9d4cd5519107a95f39763e5fde2f457f3387df0a","st":[24,330,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(
        rename = "security.gid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_gid: Option<StrInt>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnixHotplugDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90d92fb76b8139bd95c0729152332c6a66a9874ccbedc200beffe72cb74ecfad","st":[24,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"275293db34e8e6ea05bf84d16e01911a8b96a9ed0419fb64bc5ae052e042f100","st":[24,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77f4cb21ceb1460a5b859310c241668b8e99de90bdf1406bed7c0dac24c75ce0","st":[57,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bf357c0b50b68fbd67eba992abe7e86366becac9ea9e5c37138edb13395d951","st":[72,760,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e04312b55eb617420f9b0cd09c28d847a17d2d3ed1e925e8ea4e7ac49a554948","st":[70,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"10aacc16ec9a2f9ab19774f89db2d4a7ba2ec7e1fb4492032b2866a5f5f8157e","st":[70,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9036c29040f633839b49118f6b076199f1c354e8ff359071db17eb99a58b335d","st":[70,640,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TpmDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11723","chunk_sha256":"a43cf6f1d8e7041d174e480d5615e993dadfe8d25fff0f331a22aa5154ddcd4c","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9a49faba8e5b92bb18f16f9229c03475efa89e51d936015398196e87a0dc9a18","st":[22,1000,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Container TPM device path, e.g. `/dev/tpm0` (unused for VMs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"957646c5a40e365f0fcfd2a89e099e37b59496d629b107002000afbcf425a46a","st":[22,1000,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Container resource-manager path, e.g. `/dev/tpmrm0` (unused for VMs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pathrm: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PciDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d47da5c1f4201dce9b5393bc8417468a9e166f5334cec1925639e285c0ac5586","st":[57,760,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Required. PCI address of the device, e.g. `0000:00:1f.0`.
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_60","chunk_sha256":"116c7cce223a7a884f424c307284a2e3a9d14d0b0faf12a8c40dd5ea2a5c8766","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9f4a7ff920ce2d317e25cd4efaff481c549a54ff7f1ca6dad0295bc07d1c9abe","st":[70,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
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
