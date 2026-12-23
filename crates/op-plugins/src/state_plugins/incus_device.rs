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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8555bb5227974e4595707ab7dc329c04e2c7e1fff6958072226c0eb5a2384974","unstructured":"yes"} */ /// Incus device name (the map key, e.g. `"eth0"`, `"grpc-socket"`).
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d749c6562b8191c87184e1e5080b5223bbe42e4291d50d68b2ec1bfa6526991","unstructured":"yes"} */ /// The typed device definition.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4cfbf3fed32516919ca8da829e0cb7c13840016e3c4cefd100746dcbce5677b4","unstructured":"unresolved"} */ /// Sub-type when not using a managed network: bridged, macvlan, sriov,
    /// physical, ipvlan, p2p, routed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nictype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e89d9591f050b86bd874a63f27303e5c01f52a2a2c476bd564c88293d82fb6c","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83fb34e6434e54aa76b7e04869c733a9d2676a563bfc1dd6d1c6573991ee4542","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f97868986d647461eae84ca8d7077ad54d4be5b2d86dbdcb827f61e087d705e5","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2597e2720447db314d9d51c8eb71cbe94cfcd461cd4434edfe06f4e7b12856c8","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwaddr: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7055268a5296349235be2954c2cdec505bcdc308cf7a7729cd6cfda4b4a966a6","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e27fc4bb8336befb0ddf2b3fb97fa03f858049aecd1f6168aa2a6560e2b97b84","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mtu: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d2d86a5350e768f04f7b490cbae55cd7161a4839b6f2117d92de2baa7529c573","unstructured":"yes"} */ #[serde(
        rename = "boot.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub boot_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f422633892f3d6b0dcd1b3a68f1bfad25effdfcde08708a1d1cefeee3b48222d","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub vlan: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5e05571b5e34d2744b7eee2c200b57b28b34164943ff72f0aa49fcf4e7873c77","unstructured":"yes"} */ #[serde(
        rename = "vlan.tagged",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub vlan_tagged: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1e28cd65f907ed1ab8c5a7b5a75ecfb7addbd72d181c5a48806f710f34b9a2be","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e514ce596965b7caf23a6f6f6282fc40ae5215a0ed592f76a4b368a5b2d20ef2","unstructured":"yes"} */ #[serde(
        rename = "ipv4.address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e893621490c866cf4c9f22198d95faf769ae9288b32974b5504f57cf91e2b260","unstructured":"yes"} */ #[serde(
        rename = "ipv4.gateway",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b1b65851b0ee0f255a9f50f652904bc4e1eded4dbebfb961998c7288a415099b","unstructured":"yes"} */ #[serde(
        rename = "ipv4.routes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_routes: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e98234916dcb6a19e419762ad8621dd74f87df3077049e6390bfa77e4a70eba7","unstructured":"yes"} */ #[serde(
        rename = "ipv4.host_address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_host_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"87c10d6f7ca0ef20b9513a8b101496d61514e3ecb7e729d6e815d85c84d9393c","unstructured":"yes"} */ #[serde(
        rename = "ipv4.host_tables",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv4_host_tables: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c275fa5243f1ab132d3415aecd26a2d5a30f4b1d9e9edc9aac90bb4f7f5fcc9","unstructured":"yes"} */ #[serde(
        rename = "ipv6.address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"51740b396ef6d9a7ea397ef33d7ecf8df3531ff528058dd97d520c3a08b5dc86","unstructured":"yes"} */ #[serde(
        rename = "ipv6.gateway",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipv6_gateway: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"73d6ce399729200dcb5a308a7fefe303d9a4b9a5462268b0fadea625f5fc3115","unstructured":"yes"} */ #[serde(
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bd3a834bcad2a70fcb9c6a411cb8174c6fd6e5d226e6ab8e809860fbc3866c47","unstructured":"yes"} */ #[serde(
        rename = "limits.ingress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_ingress: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d04af7593380828f76c6903124834d1f797e0e159c9ff367c7fed2ab1810f72a","unstructured":"yes"} */ #[serde(
        rename = "limits.max",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_max: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ef12114e02da7779fe76458f733ae06bd62bd29d62abe187525bc0ed535906ae","unstructured":"yes"} */ #[serde(
        rename = "limits.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub limits_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"792a4e9e0bbcbc8d26f75e00dca368c89afb1e0ae45cc447af3aeca8c0e94086","unstructured":"yes"} */ #[serde(
        rename = "queue.tx.length",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub queue_tx_length: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a1686b8afebb6aa91b2df2f2e6bb0d7f1edc66d69f82df1212df9c4f3aad36d4","unstructured":"yes"} */ #[serde(rename = "io.bus", default, skip_serializing_if = "Option::is_none")]
    pub io_bus: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"90bc2e6289a0841c2efaa043821f972e471fb200bd436690baf93bd66b6e8d63","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gvrp: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bbebf77facd30c6e0bba5f36c5d032c362ea90980d02039b2f56adecdea4282","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub connected: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"813a321f5e9fdccf8bf05894433eacfeec7e946ef73d858bc07f5e1bee55120a","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceleration: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e348eb979e7b061c08cd412ece1a72525e1a71a6b622335cd68c97279b57166e","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fe659fcf5a3ae27bbdeab5da24b7234a31f76bf96710cafe7aadd80ddeaffb4","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d391d8655566b7546823345c54e46381e5e32c73544726de91258e5bfe20d0f","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"396f7ca21814bd79474d30339ef87fa73af40c0d21b28e6aed0e014e4dadf11d","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ca20a137edc58fd139a3ce4e579e315960375844bb262723e2deb9213074e41","unstructured":"yes"} */ #[serde(
        rename = "security.mac_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_mac_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d7493fcfeb92036d0ec91fc4135d3826dade6dab24dab186a07726d02ddd1aa0","unstructured":"yes"} */ #[serde(
        rename = "security.ipv4_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_ipv4_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1205201799c4fe2ad7a94efc611e6763ac3755478b9171a2c3f787712cd100a2","unstructured":"yes"} */ #[serde(
        rename = "security.ipv6_filtering",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_ipv6_filtering: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6163e358ad13572682bb91c41e9cda4b4a2465476f8667894d0a5f20cfababbe","unstructured":"yes"} */ #[serde(
        rename = "security.port_isolation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_port_isolation: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7f119e3f7a2234df796c0a621f45f825a58a5019d1969a1413d09e03c8530b89","unstructured":"yes"} */ #[serde(
        rename = "security.acls",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub security_acls: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DiskDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcb373be0c9420ad11f384052fdcbe0061a565a08aa0ce9dfdb9921a1e4d8114","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"196704621e6f0e4458180130ed8a732f5d0294b21c7b91551207d19d40b577f2","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","decisions":{"direct_pii":[990,2400],"linkable_pii":[990,2400],"secret":[970,2470]},"ip":[10,990],"pii":[40,970]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"224c3714281cddbb11008ebf2326be1c1bd0ee04279f66dac90de4d7bdd77f3d","unstructured":"unresolved"} */ /// Host-side mount-identity token for `source`: the first 16 hex chars of
    /// `sha256("dev:ino")` captured by the bridge observer, or `"-"` when the
    /// path was unstatable. Graph-asserts the mount-not-copy invariant (two
    /// devices mounting the same object share the token; a copy gets a new
    /// one) without exposing raw host inode numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_identity: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5ffb8968e597b85fd3577efd345fd1ec6ea6781c36ca138888030454491c0eb","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7715de3aa2442026c5a817090ead29529929451f4b28d60016a882b6107c4339","unstructured":"unresolved"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub readonly: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"16f48182cca728bb7da8e1084683f6483de6e75906fb003011cf1ee57d8b23b3","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82694ab92a4d7532faa46cc1183f8b573f3cd4f5b96f291712c000aeede2898d","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub recursive: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c4bd07e4c7a9eb2c4ffd2dd1bf1eb635d6662f79801aece64fb3fce5594089e","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub shift: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1fbb4a1ba95c4eda084dde79b6de0f17078d3044d1c15d166bf633bd87302b0","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a4bd72b9a25d998c26efbbd3ae05037c34cc5c0d99e0305f2279ea2aaca6aee","unstructured":"yes"} */ #[serde(
        rename = "size.state",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub size_state: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4e5855edd537ee4bfad8834c52025a0caedc6c9eee76ec47d715a42f444ac130","unstructured":"yes"} */ #[serde(
        rename = "boot.priority",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub boot_priority: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c68d1327418c773846ba856bcabc157dee92d535b0a53db212f26d0912307f9b","unstructured":"yes"} */ #[serde(
        rename = "limits.read",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_read: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"084a18615113a2e58e8f9acf4d7bbc0799f17f88a57924ec5424b0db1a3a5ed7","unstructured":"yes"} */ #[serde(
        rename = "limits.write",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_write: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7f89bab07e5d722cb6dddab4db287120d281c9da585c40cbbbf639d43962e6aa","unstructured":"yes"} */ #[serde(
        rename = "limits.max",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub limits_max: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e60b12ea8ce4879569f1c1757006d6b8214d1f559a436532a5ca1f1cdd881a90","unstructured":"yes"} */ #[serde(rename = "io.bus", default, skip_serializing_if = "Option::is_none")]
    pub io_bus: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"464d186f27123c5f22d67d614da102258bbfbaadf27b67b1a50a467665953c4d","unstructured":"yes"} */ #[serde(rename = "io.cache", default, skip_serializing_if = "Option::is_none")]
    pub io_cache: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9c9a79c28a7a0296cb39ad33f57ca13205aacd469207e089dc3b0e63621745c6","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagation: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7eded7a262b4ebe4ae291592c5a06e7ddbbdced52a39de75e79b61a31f3483b7","unstructured":"yes"} */ #[serde(
        rename = "raw.mount.options",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub raw_mount_options: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ca01c0225fab12efc50b043f7b322f80aeed6b6359a5457374abe43f05e5a4f","unstructured":"yes"} */ #[serde(
        rename = "ceph.cluster_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ceph_cluster_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de4134aff8dee3c3f0d620470dce8db1b0986e09fa289f704a0a5b540861f302","unstructured":"yes"} */ #[serde(
        rename = "ceph.user_name",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ceph_user_name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"38fe45b2ffad8ccb2fc575603f37a73b647eb42fed5d572ad71ce971c450243f","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wwn: Option<String>,
}

/// Shared by `unix-char` and `unix-block` (identical key set).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnixDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51e0ebe5dafbedeef3b5cd24ee49bebb86260021ce59056facca0a7c5860fd6f","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a721c5735dba66bc3cbc88bd08c4969b6e47750845b81d1913ae2922714ca337","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5eb01b34755a57109af7ade2ed1bd6bb1ea24fcf270330017956cc7ee22b91d8","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a6862dfa6a1ffba2e63c625d12041954740026cbc447dd4382db08eafc5a54b","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"22775eb0b84674382bd71d9e04c17da1e9930ddbe43307285306192965716367","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed387f9f85d964ec8fa79abd64d5954b6175d7d58d9c2ab68ca6340fb56c1139","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub major: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db431d437fad7fca6136b3a9c48a81a8295a5068073af9ceb14acc7b3c61552f","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub minor: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"214003255d723a21be77ec357bc694af9f30a98db2040f836679866bb59e4143","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UsbDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5ecbc888cc2c784aeb46a78a_structured-v3_1054","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"4a5262016e9ad8e8b3a71268c6fff8bb183a76d00e787c03e3652372503a5fe0","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_LOW-baseline-resolved-profile_catalog-min.json","version_id":"ver_5ecbc888cc2c784aeb46a78a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":820,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b8d5a07fc7bf3a1dd7a267c973446e9cbb0d37ef535c93d004c5fc1e1cb6a1d7","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"35590265edad5a0056d8a1d9a0a44b8627c10626546c34e8d45c351f8eca45cb","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb2dda8441d82f907e401b3de612802daa8df17fb48959ccf79c73197d6513cd","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub busnum: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4778f43954ad55baf007b076205f7e9359138dd267278f498c4ffdb03db47912","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub devnum: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12032","chunk_sha256":"8d30dcda30f167f7609e982c973c8ee66b24a6661c0843a5027209731ed00620","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":800,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"fdf5b4f7a9568cb2382ad124d698c08d47d7f99cd1be99b7526377244cfa9135","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1818","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":640,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b782e7f266936827e8d9483295ed9a2d67c47a53aac85605b965af3dc2498594","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c11c7f178ee7089e75bcae9c6dbe3fb280e94f4ab8bf18b4f0b3f20e10fbc21","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b91dc386d50323eff04ac872c1f344861aa72a722776f601074b37c21c1ede47","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96f3917b755f5ce84b13ef972eec071c12ba3f6a536696d643ec4664eb634698","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GpuDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8e92574fb9831601dddfaa7a75b74990b07a99e02c501a92dda89cd8db08bfda","unstructured":"yes"} */ /// Sub-type: physical (default), mdev, mig, sriov.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gputype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2632","chunk_sha256":"d8402546cd0631b07a013de4d9e73e3a65cff6e9d2e0b1f144444542961cdb40","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"cca6edccedef9b7fd4b59c574cf389f50862b10dc71e5b0340b0def6b131b308","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86cb4c9877c5bf52c00e4c47060c23a3eb7e1cf145e3e46615feb1af8dde2053","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9bc761c7a40ab24460f464ee01bd46560aa1914109163ce0a245409d5b52c35f","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"786755add28c7fb64c12cfc0a2c50b4453adef430e72b31e1d4eeeb7d957a56a","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf88ac91a0a6928a5a2ef63f98f1101c546560d5747220055d13e8c93d8633b7","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a19d15201fe2a1bd08af7c011f5c0ad96697f4c2f1052fb51c16e89756ef471","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a7f27ceeb50aa5926f5e0b2f500b5a56e773e046d9819780d2772326b079e781","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1b999fc05a3e6c8514022a7de80f9d7f55ff643dff4d8fd3e96298357883f00d","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdev: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c46ea4b067664461368ae4f2d864277f9acdf3333c79b53cdb02bc88053017ac","unstructured":"yes"} */ #[serde(rename = "mig.ci", default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mig_ci: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1e36605591cf5c77d9550a9829cdb0fd6111e746850fed955d1021679c37775","unstructured":"yes"} */ #[serde(rename = "mig.gi", default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mig_gi: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_feb2bd2c972de4e07900edcf_structured-v3_639","chunk_sha256":"e9e965f22fd7684a8a69c375b1e112fc7ccd300d85bf54162aa332b43d30619c","source_sha256":"21b6f3b118b6e5b305aaed3a0e4b70fa5d1d9aa388a0b92e7d6ddfed69e93ac3","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/nist-sp-800-171-rev3-catalog-official.json","version_id":"ver_feb2bd2c972de4e07900edcf"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"916f4ff2d7d2a3289ca16cfee0ac032829a9f44918ed225d6dba40ceee5c2e48","unstructured":"yes"} */ #[serde(rename = "mig.uuid", default, skip_serializing_if = "Option::is_none")]
    pub mig_uuid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InfinibandDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"388288d9a9a5cc22dc8ad5530cc80324fbecdc145b3f40063788cec0747959f8","unstructured":"unresolved"} */ /// Sub-type: physical or sriov.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nictype: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"56cbe70756724646bf08f2bb9aadf07a3440edab335cf67c5e4eefc78cf783ab","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5b21ba18220cc1055e879e1c92649111039998916e5dcbb99953a2d33cdac14e","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c851124f849a522916a7f201_structured-v2_1785","chunk_sha256":"9a5160e9568334e3e3a4b42f6464ce53631d4a8fb3c162af2181d8f5915bc4f9","source_sha256":"776a001751702915972260dfd9fdf47681e1aba7d6f40658386c338a4158f909","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_c851124f849a522916a7f201"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"5d04c72aedf8e324e0296a5a9499d70718f63dddd6d1133cdf369bc741b9eb94","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwaddr: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3522a792524405b0e4b7c346055be80992c4472ff92ee934d5cd173cd33ce86a","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub mtu: Option<StrInt>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProxyDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4634","chunk_sha256":"2df5cd214f3543daf8d7275b8acd358ac8345a034515d4e6c04d8d8c068bf591","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"51f66725d49107fac628052e55592c175528ee7d30a654b8a4915a6dfcfb1e94","unstructured":"yes"} */ /// Required. Target the proxy connects to, e.g. `tcp:127.0.0.1:50051`.
    pub connect: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0f49ca60b34660208ea56ed89dd594ba8abdf8c397a53d9a58f7ab9eb305a85f","unstructured":"yes"} */ /// Required. Address the proxy listens on, e.g. `unix:/run/assistant.sock`.
    pub listen: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a2a7c666907c65b21e7407c502d6f6dbc78bb0acc7f59f1429c4cac5c90d60c7","unstructured":"unresolved"} */ /// `host` (default) or `instance`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0d6e09417b8018dff24738270aabb86b1731de5ff07d1d4b6b59018682169acc","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub nat: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e58585943679b23dde92a1099e2ccfcc6262ef4074cd13ed34df554a1cebcbea","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub proxy_protocol: Option<StrBool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41dbac67cc040cc93bf0c9048e482c95cfe15edaa13af18167b585ea8d0666bc","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58e01e2388dacf575a9fc07ff54fbb2262f610764d0cef299b61a6b79a3be8f8","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"59231bc3bb6bce6e3e81d76d943a45215d3f54e66094a1845356a89845c5c8a2","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[0,1000],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"419ade9ffef983d93d48e30337b5bf52bc9c986b71a1ce6fe7f3b1c551aa5d03","unstructured":"yes"} */ #[serde(
        rename = "security.uid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b0c6657b53ac7c2663fe9740275e1280b81f0d5644b1db83d75d9348281d16b","unstructured":"yes"} */ #[serde(
        rename = "security.gid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>")]
    pub security_gid: Option<StrInt>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnixHotplugDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2615f403e26c1fd4b03ed5e0529f404b223d693a13342f118ad14ac661c3822c","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendorid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec87630b51be1ec7a8d7238490db3dddbf8c3e48292b69b2a72ed01177a86dcd","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub productid: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77b5e3106348b466bbcbd15324b9e2a2afc1433cda3ef3d907b4de3f17941508","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"651eabfa02b98f4e6b2a3f1e350a7d57b402ec42c593b7a79bc573f211d96791","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub uid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d8cd0e64da69e72bfd96af90ab77695b259231859585cfb4675265e0550d773","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub gid: Option<StrInt>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"89f83b33c5dc2b2a887773c2311e2a908f341866ffeae2cbad7d883b471e986d","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd5fc5322f2e1bb1890b873c70e3479d21773329d2f508560a4ea810017094a7","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub required: Option<StrBool>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TpmDevice {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11723","chunk_sha256":"a43cf6f1d8e7041d174e480d5615e993dadfe8d25fff0f331a22aa5154ddcd4c","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0573e26939825b4dc563b6e4625e2b282ff00a7364451d94cfc10189f9d5212f","unstructured":"yes"} */ /// Container TPM device path, e.g. `/dev/tpm0` (unused for VMs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"846a565b319e20db0be2679f09c4ced5fe0d42f098f8b2b10afa58d9cb3dab16","unstructured":"yes"} */ /// Container resource-manager path, e.g. `/dev/tpmrm0` (unused for VMs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pathrm: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PciDevice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7abab1771063c28a1ffbef2d37dfb65a706f455b8c87c9e959950ac7a60b8498","unstructured":"yes"} */ /// Required. PCI address of the device, e.g. `0000:00:1f.0`.
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_60","chunk_sha256":"116c7cce223a7a884f424c307284a2e3a9d14d0b0faf12a8c40dd5ea2a5c8766","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"379ce8b0d2002c2dac0ffd799cbdeab5f78f091386a26c64d2049619e8ea9682","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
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
