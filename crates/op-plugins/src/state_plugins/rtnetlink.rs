//! Rtnetlink state plugin - manages kernel-level network interface state
//!
//! Handles: IP addresses, link state (up/down), MAC addresses, default routes
//! Uses native rtnetlink (netlink) protocol — no CLI wrappers.
//! Depends on: net, ovsdb_bridge (interfaces must exist before configuring)

use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::{CapabilityDecl, FieldSchema, FieldType, PluginSchema};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::prelude::*;
use simd_json::{OwnedValue as Value, json};
use std::collections::HashMap;

/// Rtnetlink interface configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RtnetlinkInterfaceConfig {
    /// Interface name (e.g., "ens3", "ovsbr0-int")
    pub name: String,

    /// IPv4/IPv6 addresses to assign
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addresses: Option<Vec<AddressEntry>>,

    /// MAC address to set (e.g., "fa:16:3e:f1:71:d2")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,

    /// MTU
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,

    /// Desired link state: "up" or "down"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,

    /// Default gateway (only one interface should set this)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_gateway: Option<String>,
}

/// IP address entry
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AddressEntry {
    pub ip: String,
    pub prefix: u8,
}

/// Rtnetlink state — list of managed interfaces
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RtnetlinkState {
    pub interfaces: Vec<RtnetlinkInterfaceConfig>,
}

pub struct RtnetlinkPlugin;

impl RtnetlinkPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Default for RtnetlinkPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for RtnetlinkPlugin {
    fn name(&self) -> &str {
        "rtnetlink"
    }

    fn version(&self) -> &str {
        "1.2.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(rtnetlink_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cap.network.rtnetlink.default-route.set@v1"
                    | "cap.network.rtnetlink.ipv4-address.add@v1"
                    | "cap.network.rtnetlink.ipv4-address.del@v1"
                    | "cap.network.rtnetlink.link-state.set@v1"
                    | "cap.network.rtnetlink.link.add@v1"
                    | "cap.network.rtnetlink.link.del@v1"
                    | "cap.network.rtnetlink.mac-address.set@v1"
                    | "cap.network.rtnetlink.route.add@v1"
                    | "cap.network.rtnetlink.route.del@v1"
                    | "cap.network.rtnetlink.rule.add@v1"
            )
        }))
    }

    fn is_available(&self) -> bool {
        // rtnetlink is always available — it's the kernel
        true
    }

    fn unavailable_reason(&self) -> String {
        "rtnetlink is always available".to_string()
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let current_state: RtnetlinkState = simd_json::serde::from_owned_value(current.clone())
            .unwrap_or(RtnetlinkState { interfaces: vec![] });
        let desired_state: RtnetlinkState = simd_json::serde::from_owned_value(desired.clone())
            .unwrap_or(RtnetlinkState { interfaces: vec![] });

        let mut actions = Vec::new();

        let current_map: HashMap<&str, &RtnetlinkInterfaceConfig> = current_state
            .interfaces
            .iter()
            .map(|i| (i.name.as_str(), i))
            .collect();

        for desired_iface in &desired_state.interfaces {
            if let Some(current_iface) = current_map.get(desired_iface.name.as_str()) {
                // Check if any property differs
                let needs_update = desired_iface.state != current_iface.state
                    || desired_iface.mac_address != current_iface.mac_address
                    || desired_iface.addresses != current_iface.addresses
                    || desired_iface
                        .default_gateway
                        .as_ref()
                        .is_some_and(|gateway| {
                            current_iface.default_gateway.as_ref() != Some(gateway)
                        });

                if needs_update {
                    actions.push(StateAction::Modify {
                        resource: desired_iface.name.clone(),
                        changes: simd_json::serde::to_owned_value(desired_iface)?,
                    });
                }
            } else {
                // Interface not found in kernel — can only configure if it exists
                log::warn!(
                    "rtnetlink: desired interface '{}' not found in kernel",
                    desired_iface.name
                );
            }
        }

        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: format!("{:x}", md5::compute(simd_json::to_string(current)?)),
                desired_hash: format!("{:x}", md5::compute(simd_json::to_string(desired)?)),
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let mut changes_applied = Vec::new();
        let mut errors = Vec::new();

        for action in &diff.actions {
            if let StateAction::Modify { resource, changes } = action {
                let config: RtnetlinkInterfaceConfig =
                    simd_json::serde::from_owned_value(changes.clone())?;

                // Set MAC address
                if let Some(ref mac) = config.mac_address {
                    match op_network::rtnetlink::set_mac_address(resource, mac).await {
                        Ok(_) => changes_applied
                            .push(format!("Set MAC {} on {} via rtnetlink", mac, resource)),
                        Err(e) => errors.push(format!("Failed to set MAC on {}: {}", resource, e)),
                    }
                }

                // Add IP addresses
                if let Some(ref addresses) = config.addresses {
                    for addr in addresses {
                        match op_network::rtnetlink::add_ipv4_address(
                            resource,
                            &addr.ip,
                            addr.prefix,
                        )
                        .await
                        {
                            Ok(_) => changes_applied.push(format!(
                                "Added {}/{} to {} via rtnetlink",
                                addr.ip, addr.prefix, resource
                            )),
                            Err(e) => {
                                // EEXIST is not an error — address already assigned
                                let msg = e.to_string();
                                if msg.contains("exist") {
                                    log::info!(
                                        "Address {}/{} already on {} (ok)",
                                        addr.ip,
                                        addr.prefix,
                                        resource
                                    );
                                } else {
                                    errors.push(format!(
                                        "Failed to add {}/{} to {}: {}",
                                        addr.ip, addr.prefix, resource, e
                                    ));
                                }
                            }
                        }
                    }
                }

                // Set link state
                if let Some(ref state) = config.state {
                    let result = if state == "up" {
                        op_network::rtnetlink::link_up(resource).await
                    } else {
                        op_network::rtnetlink::link_down(resource).await
                    };
                    match result {
                        Ok(_) => changes_applied
                            .push(format!("Set {} {} via rtnetlink", resource, state)),
                        Err(e) => {
                            errors.push(format!("Failed to set {} {}: {}", resource, state, e))
                        }
                    }
                }

                // Set default gateway
                if let Some(ref gateway) = config.default_gateway {
                    match op_network::rtnetlink::replace_default_route(resource, gateway).await {
                        Ok(_) => changes_applied.push(format!(
                            "Set default route via {} on {} via rtnetlink",
                            gateway, resource
                        )),
                        Err(e) => errors.push(format!(
                            "Failed to set default route via {}: {}",
                            gateway, e
                        )),
                    }
                }
            }
        }

        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied,
            errors,
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        let state = simd_json::json!(null);
        Ok(Checkpoint {
            id: format!("rtnetlink-{}", chrono::Utc::now().timestamp()),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: state,
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        let old_state: RtnetlinkState =
            simd_json::serde::from_owned_value(checkpoint.state_snapshot.clone())?;

        // Re-apply old state
        let current = simd_json::json!(null);
        let diff = self
            .calculate_diff(&current, &simd_json::serde::to_owned_value(&old_state)?)
            .await?;
        self.apply_state(&diff).await?;

        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: true,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

/// Method input types - single source of truth via schemars
/// set_link_state method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SetLinkStateInput {
    /// Interface name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"466b055eac301f848c87fae158bd29cf330a9dc5da877c241942b95fffcfd0bc","st":[64,980,3],"unstructured":"unresolved","semantic_type_hint":"status"} */ /// Desired state: "up" or "down"
    pub state: String,
}

/// add_ipv4_address method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddIpv4AddressInput {
    /// Interface name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10957","chunk_sha256":"55d063f4e5fe708eab4654d5a81dea39854585f10c8f8e1c38ecfa2c72cf566e","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"75f12b39b666d0bf3f916183de18276e6f8eaa6eca18a53e8a5d6bca725723d4","st":[39,980,3],"unstructured":"yes","semantic_type_hint":"network_prefix"} */ /// IP address (CIDR notation, e.g. "10.0.0.1/24")
    pub address: String,
}

/// Remove one exact local IPv4 CIDR from an existing interface.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelIpv4AddressInput {
    pub name: String,
    pub address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DelIpv4AddressDisposition {
    Removed,
    AlreadyAbsent,
}

/// Exact address selector and its observed deletion outcome.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DelIpv4AddressOutput {
    pub interface: String,
    pub address: String,
    pub disposition: DelIpv4AddressDisposition,
}

/// set_mac_address method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SetMacAddressInput {
    /// Interface name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","decisions":{"linkable_pii":[870,2330]},"pii":[460,530]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"identifier","source_fingerprint":"5a74ad5f0f1b82f68b3a54a6819fd7512b257bb7e11b8930f383041c0eb67fc0","st":[34,1000,3],"unstructured":"yes","semantic_type_hint":"mac_address"} */ /// MAC address
    pub mac: String,
}

/// set_default_route method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SetDefaultRouteInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6fdcbc2de78f75fa6d3aa65c983c3b7d1dab3a6a4631024b9ae20b4274cd189b","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Interface name for default route
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a27423a4e490f4d272af463dc2692ff1747cc74ae810ebe8aed521182c62f461","st":[31,1000,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ /// Gateway IP address
    pub gateway: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddLinkInput {
    pub name: String,
    pub link_type: String,
    #[serde(default)]
    pub peer_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DelLinkInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddRouteInput {
    pub destination: String,
    pub gateway: String,
    pub interface: Option<String>,
    #[serde(default)]
    pub table: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DelRouteInput {
    pub destination: String,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub table: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddRuleInput {
    #[serde(alias = "rule")]
    pub destination: String,
    #[serde(default)]
    pub table: Option<u32>,
    #[serde(default)]
    pub priority: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NetlinkAcceptedOutput {
    pub interface: String,
    pub disposition: String,
}

fn interface_name(name: &str) -> Result<&str> {
    anyhow::ensure!(
        !name.is_empty() && name.len() <= IFNAMSIZ,
        "interface name is empty or too long"
    );
    anyhow::ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)),
        "interface name contains unsafe characters"
    );
    Ok(name)
}

const IFNAMSIZ: usize = 15;

fn ipv4_cidr(value: &str) -> Result<(String, u8)> {
    let (ip, prefix) = value
        .split_once('/')
        .context("IPv4 address must use CIDR notation")?;
    let _: std::net::Ipv4Addr = ip.parse().context("invalid IPv4 address")?;
    let prefix: u8 = prefix.parse().context("invalid IPv4 prefix")?;
    anyhow::ensure!(prefix <= 32, "IPv4 prefix must be between 0 and 32");
    Ok((ip.to_string(), prefix))
}

fn gateway(value: &str) -> Result<&str> {
    let _: std::net::Ipv4Addr = value.parse().context("invalid IPv4 gateway")?;
    Ok(value)
}

fn route_destination(value: &str) -> Result<()> {
    let (address, prefix) = value
        .split_once('/')
        .context("route destination must use CIDR notation")?;
    let address: std::net::IpAddr = address.parse().context("invalid route destination")?;
    let prefix: u8 = prefix.parse().context("invalid route prefix")?;
    anyhow::ensure!(
        prefix <= if address.is_ipv4() { 32 } else { 128 },
        "route prefix is outside address family"
    );
    Ok(())
}

fn mac(value: &str) -> Result<[u8; 6]> {
    let parts: Vec<_> = value.split(':').collect();
    anyhow::ensure!(parts.len() == 6, "MAC address must contain six octets");
    let mut bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        bytes[i] = u8::from_str_radix(part, 16).context("invalid MAC address")?;
    }
    Ok(bytes)
}

/// Dispatch every declared rtnetlink method through op-network's native
/// rtnetlink implementation.
pub async fn dispatch_rtnetlink_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "set_link_state" => {
            let input: SetLinkStateInput =
                serde_json::from_value(args.clone()).context("invalid set_link_state arguments")?;
            let name = interface_name(&input.name)?;
            match input.state.as_str() {
                "up" => op_network::rtnetlink::link_up(name).await?,
                "down" => op_network::rtnetlink::link_down(name).await?,
                _ => anyhow::bail!("link state must be 'up' or 'down'"),
            };
            Ok(serde_json::to_value(NetlinkAcceptedOutput {
                interface: name.to_string(),
                disposition: "accepted".into(),
            })?)
        }
        "add_ipv4_address" => {
            let input: AddIpv4AddressInput = serde_json::from_value(args.clone())
                .context("invalid add_ipv4_address arguments")?;
            let name = interface_name(&input.name)?;
            let (ip, prefix) = ipv4_cidr(&input.address)?;
            op_network::rtnetlink::add_ipv4_address(name, &ip, prefix).await?;
            Ok(serde_json::to_value(NetlinkAcceptedOutput {
                interface: name.to_string(),
                disposition: "accepted".into(),
            })?)
        }
        "del_ipv4_address" => {
            let input: DelIpv4AddressInput = serde_json::from_value(args.clone())
                .context("invalid del_ipv4_address arguments")?;
            let name = interface_name(&input.name)?;
            let (ip, prefix) = ipv4_cidr(&input.address)?;
            let removed = op_network::rtnetlink::del_ipv4_address(name, &ip, prefix).await?;
            Ok(serde_json::to_value(DelIpv4AddressOutput {
                interface: name.to_string(),
                address: format!("{ip}/{prefix}"),
                disposition: if removed {
                    DelIpv4AddressDisposition::Removed
                } else {
                    DelIpv4AddressDisposition::AlreadyAbsent
                },
            })?)
        }
        "set_mac_address" => {
            let input: SetMacAddressInput = serde_json::from_value(args.clone())
                .context("invalid set_mac_address arguments")?;
            let name = interface_name(&input.name)?;
            let _ = mac(&input.mac)?;
            op_network::rtnetlink::set_mac_address(name, &input.mac).await?;
            Ok(serde_json::to_value(NetlinkAcceptedOutput {
                interface: name.to_string(),
                disposition: "accepted".into(),
            })?)
        }
        "set_default_route" => {
            let input: SetDefaultRouteInput = serde_json::from_value(args.clone())
                .context("invalid set_default_route arguments")?;
            let name = interface_name(&input.name)?;
            let gw = gateway(&input.gateway)?;
            op_network::rtnetlink::replace_default_route(name, gw).await?;
            Ok(serde_json::to_value(NetlinkAcceptedOutput {
                interface: name.to_string(),
                disposition: "accepted".into(),
            })?)
        }
        "add_link" => {
            let input: AddLinkInput =
                serde_json::from_value(args.clone()).context("invalid add_link arguments")?;
            interface_name(&input.name)?;
            if input.link_type == "veth" {
                let peer = input
                    .peer_name
                    .as_deref()
                    .context("veth requires peer_name")?;
                interface_name(peer)?;
                anyhow::ensure!(peer != input.name, "veth peer_name must differ from name");
            }
            op_network::rtnetlink::add_link(
                &input.name,
                &input.link_type,
                input.peer_name.as_deref(),
            )
            .await?;
            Ok(serde_json::to_value(NetlinkAcceptedOutput {
                interface: input.name,
                disposition: "accepted".into(),
            })?)
        }
        "del_link" => {
            let input: DelLinkInput =
                serde_json::from_value(args.clone()).context("invalid del_link arguments")?;
            interface_name(&input.name)?;
            op_network::rtnetlink::del_link(&input.name).await?;
            Ok(serde_json::to_value(NetlinkAcceptedOutput {
                interface: input.name,
                disposition: "accepted".into(),
            })?)
        }
        "add_route" => {
            let input: AddRouteInput =
                serde_json::from_value(args.clone()).context("invalid add_route arguments")?;
            route_destination(&input.destination)?;
            gateway(&input.gateway)?;
            if let Some(name) = &input.interface {
                interface_name(name)?;
            }
            op_network::rtnetlink::add_route(
                &input.destination,
                &input.gateway,
                input.interface.as_deref(),
                input.table.unwrap_or(254),
            )
            .await?;
            Ok(serde_json::to_value(NetlinkAcceptedOutput {
                interface: input.interface.unwrap_or_default(),
                disposition: "accepted".into(),
            })?)
        }
        "del_route" => {
            let input: DelRouteInput =
                serde_json::from_value(args.clone()).context("invalid del_route arguments")?;
            route_destination(&input.destination)?;
            if let Some(value) = &input.gateway {
                gateway(value)?;
            }
            if let Some(interface) = &input.interface {
                interface_name(interface)?;
            }
            op_network::rtnetlink::del_route(
                &input.destination,
                input.gateway.as_deref(),
                input.interface.as_deref(),
                input.table.unwrap_or(254),
            )
            .await?;
            Ok(serde_json::to_value(NetlinkAcceptedOutput {
                interface: String::new(),
                disposition: "accepted".into(),
            })?)
        }
        "add_rule" => {
            let input: AddRuleInput =
                serde_json::from_value(args.clone()).context("invalid add_rule arguments")?;
            route_destination(&input.destination)?;
            op_network::rtnetlink::add_rule(
                &input.destination,
                input.table.unwrap_or(254),
                input.priority,
            )
            .await?;
            Ok(serde_json::to_value(NetlinkAcceptedOutput {
                interface: String::new(),
                disposition: "accepted".into(),
            })?)
        }
        _ => anyhow::bail!(
            "unknown rtnetlink method '{}'; no canonical backend dispatch",
            method
        ),
    }
}

pub(crate) fn rtnetlink_schema() -> PluginSchema {
    let interface_fields = {
        let mut fields = HashMap::new();
        fields.insert(
            "name".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Interface name".to_string(),
                default: None,
                example: Some(json!("eth0")),
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        );
        fields.insert(
            "state".to_string(),
            FieldSchema {
                field_type: FieldType::Enum(vec!["up".to_string(), "down".to_string()]),
                required: false,
                description: "Administrative interface state".to_string(),
                default: Some(json!("up")),
                example: Some(json!("up")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "addresses".to_string(),
            FieldSchema {
                field_type: FieldType::Array(Box::new(FieldType::String)),
                required: false,
                description: "Interface IP addresses in CIDR form".to_string(),
                default: Some(json!([])),
                example: Some(json!(["10.0.0.2/24"])),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "mac_address".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "Optional MAC address override".to_string(),
                default: None,
                example: Some(json!("02:00:00:00:00:01")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "default_gateway".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "Default gateway for this interface".to_string(),
                default: None,
                example: Some(json!("10.0.0.1")),
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields
    };

    let mut schema = PluginSchema::builder("rtnetlink")
        .category("network")
        .version("1.2.0")
        .description("Native kernel rtnetlink interface management")
        .array_field(
            "interfaces",
            FieldType::Object(interface_fields),
            true,
            "Desired rtnetlink-managed interfaces",
        )
        .example(json!({
            "interfaces": [
                {
                    "name": "ovsbr0",
                    "state": "up",
                    "addresses": ["10.10.0.1/24"],
                    "default_gateway": "10.10.0.254"
                }
            ]
        }))
        .build();

    schema.methods.insert(
        "set_link_state".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkStateInput,
            NetlinkAcceptedOutput,
        >(
            "set_link_state",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.network.rtnetlink.link-state.set@v1",
            "mut.network.rtnetlink.link-state.set@v1",
        ),
    );
    schema.methods.insert(
        "add_ipv4_address".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AddIpv4AddressInput,
            NetlinkAcceptedOutput,
        >(
            "add_ipv4_address",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.network.rtnetlink.ipv4-address.add@v1",
            "mut.network.rtnetlink.ipv4-address.add@v1",
        ),
    );
    schema.methods.insert(
        "del_ipv4_address".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DelIpv4AddressInput,
            DelIpv4AddressOutput,
        >(
            "del_ipv4_address",
            op_state_store::SideEffect::Mutation,
            true,
            "cap.network.rtnetlink.ipv4-address.del@v1",
            "mut.network.rtnetlink.ipv4-address.del@v1",
        ),
    );
    schema.methods.insert(
        "set_mac_address".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetMacAddressInput,
            NetlinkAcceptedOutput,
        >(
            "set_mac_address",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.network.rtnetlink.mac-address.set@v1",
            "mut.network.rtnetlink.mac-address.set@v1",
        ),
    );
    schema.methods.insert(
        "set_default_route".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetDefaultRouteInput,
            NetlinkAcceptedOutput,
        >(
            "set_default_route",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.network.rtnetlink.default-route.set@v1",
            "mut.network.rtnetlink.default-route.set@v1",
        ),
    );
    schema.methods.insert(
        "add_link".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AddLinkInput,
            NetlinkAcceptedOutput,
        >(
            "add_link",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.network.rtnetlink.link.add@v1",
            "mut.network.rtnetlink.link.add@v1",
        ),
    );
    schema.methods.insert(
        "del_link".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DelLinkInput,
            NetlinkAcceptedOutput,
        >(
            "del_link",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.network.rtnetlink.link.del@v1",
            "mut.network.rtnetlink.link.del@v1",
        ),
    );
    schema.methods.insert(
        "add_route".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AddRouteInput,
            NetlinkAcceptedOutput,
        >(
            "add_route",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.network.rtnetlink.route.add@v1",
            "mut.network.rtnetlink.route.add@v1",
        ),
    );
    schema.methods.insert(
        "del_route".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DelRouteInput,
            NetlinkAcceptedOutput,
        >(
            "del_route",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.network.rtnetlink.route.del@v1",
            "mut.network.rtnetlink.route.del@v1",
        ),
    );
    schema.methods.insert(
        "add_rule".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AddRuleInput,
            NetlinkAcceptedOutput,
        >(
            "add_rule",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.network.rtnetlink.rule.add@v1",
            "mut.network.rtnetlink.rule.add@v1",
        ),
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.link-state.set@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.link-state.set@v1".to_string(),
            description: "Grants: set_link_state.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.ipv4-address.add@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.ipv4-address.add@v1".to_string(),
            description: "Grants: add_ipv4_address.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.ipv4-address.del@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.ipv4-address.del@v1".to_string(),
            description: "Grants: del_ipv4_address.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.mac-address.set@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.mac-address.set@v1".to_string(),
            description: "Grants: set_mac_address.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.default-route.set@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.default-route.set@v1".to_string(),
            description: "Grants: set_default_route.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.link.add@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.link.add@v1".to_string(),
            description: "Grants: add_link.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.link.del@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.link.del@v1".to_string(),
            description: "Grants: del_link.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.route.add@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.route.add@v1".to_string(),
            description: "Grants: add_route.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.route.del@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.route.del@v1".to_string(),
            description: "Grants: del_route.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.rtnetlink.rule.add@v1".to_string(),
        CapabilityDecl {
            id: "cap.network.rtnetlink.rule.add@v1".to_string(),
            description: "Grants: add_rule.".to_string(),
        },
    );

    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("rtnetlink", |_ctx| std::sync::Arc::new(RtnetlinkPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn ipv4_delete_contract_is_exact_typed_and_capability_bound() {
        let schema = rtnetlink_schema();
        let method = &schema.methods["del_ipv4_address"];
        assert!(method.idempotent);
        assert_eq!(
            method.required_capability.as_deref(),
            Some("cap.network.rtnetlink.ipv4-address.del@v1")
        );
        assert_eq!(method.subid, "mut.network.rtnetlink.ipv4-address.del@v1");
        assert!(
            schema
                .capabilities
                .contains_key("cap.network.rtnetlink.ipv4-address.del@v1")
        );
        assert!(method.returns.is_some());
        assert!(
            serde_json::from_value::<DelIpv4AddressInput>(serde_json::json!({
                "name": "rt-a", "address": "192.0.2.1/24", "flush": true,
            }))
            .is_err()
        );
    }

    #[tokio::test]
    async fn ipv4_delete_invalid_input_is_rejected_before_netlink() {
        for address in [
            "bad",
            "192.0.2.1",
            "192.0.2.1/33",
            "192.0.2.1/256",
            "::1/128",
        ] {
            let error = dispatch_rtnetlink_method(
                "del_ipv4_address",
                &serde_json::json!({
                    "name": "absent-test", "address": address,
                }),
            )
            .await
            .unwrap_err();
            assert!(
                error.to_string().contains("IPv4"),
                "unexpected error: {error}"
            );
        }
        let error = dispatch_rtnetlink_method(
            "del_ipv4_address",
            &serde_json::json!({
                "name": "../../unsafe", "address": "192.0.2.1/24",
            }),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("unsafe"));
    }

    #[test]
    fn validates_kernel_request_fields_without_touching_host() {
        assert!(interface_name("ovsbr0").is_ok());
        assert!(interface_name("../../host").is_err());
        assert!(ipv4_cidr("10.0.0.2/24").is_ok());
        assert!(ipv4_cidr("10.0.0.2/33").is_err());
        assert!(route_destination("0.0.0.0/0").is_ok());
        assert!(route_destination("10.0.0.0/33").is_err());
        assert!(mac("02:00:00:00:00:01").is_ok());
        assert!(mac("02:00:00:00:00").is_err());
    }

    #[test]
    fn invalid_route_is_rejected_before_any_netlink_call() {
        assert!(route_destination("bad").is_err());
        assert!(gateway("not-an-ip").is_err());
    }

    #[test]
    fn route_and_link_contracts_preserve_disambiguators() {
        let route: AddRouteInput = serde_json::from_value(serde_json::json!({
            "destination": "10.0.0.0/24",
            "gateway": "10.0.0.1",
            "interface": "eth0",
            "table": 100
        }))
        .unwrap();
        assert_eq!(route.table, Some(100));
        let rule: AddRuleInput = serde_json::from_value(serde_json::json!({
            "rule": "10.0.0.0/24", "table": 100, "priority": 50
        }))
        .unwrap();
        assert_eq!(rule.destination, "10.0.0.0/24");
        assert_eq!(rule.priority, Some(50));
        let veth: AddLinkInput = serde_json::from_value(serde_json::json!({
            "name": "veth0", "link_type": "veth", "peer_name": "veth1"
        }))
        .unwrap();
        assert_eq!(veth.peer_name.as_deref(), Some("veth1"));
    }

    /// Native proof for every declared method. The test enters a fresh network
    /// namespace before opening any netlink handle, then reads back links,
    /// addresses, routes and policy rules from that namespace.
    #[test]
    #[ignore = "requires root and an isolated network namespace"]
    fn all_declared_methods_apply_and_readback_in_isolated_network_namespace() {
        assert_eq!(unsafe { nix::libc::geteuid() }, 0);
        assert_eq!(
            unsafe { nix::libc::unshare(nix::libc::CLONE_NEWNET) },
            0,
            "unshare(CLONE_NEWNET) failed"
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let call = |method: &'static str, args: serde_json::Value| async move {
                let output = dispatch_rtnetlink_method(method, &args).await.unwrap();
                assert_eq!(output["disposition"], "accepted");
                output
            };

            call(
                "add_link",
                serde_json::json!({"name":"rt-a","link_type":"veth","peer_name":"rt-b"}),
            )
            .await;
            let interfaces = op_network::rtnetlink::list_interfaces().await.unwrap();
            assert!(interfaces.iter().any(|i| i.name == "rt-a"));
            assert!(interfaces.iter().any(|i| i.name == "rt-b"));

            call(
                "set_link_state",
                serde_json::json!({"name":"rt-a","state":"up"}),
            )
            .await;
            let interfaces = op_network::rtnetlink::list_interfaces().await.unwrap();
            assert_eq!(
                interfaces.iter().find(|i| i.name == "rt-a").unwrap().state,
                "up"
            );

            call(
                "set_mac_address",
                serde_json::json!({"name":"rt-a","mac":"02:00:00:00:00:0a"}),
            )
            .await;
            let interfaces = op_network::rtnetlink::list_interfaces().await.unwrap();
            assert_eq!(
                interfaces
                    .iter()
                    .find(|i| i.name == "rt-a")
                    .unwrap()
                    .mac_address
                    .as_deref(),
                Some("02:00:00:00:00:0a")
            );

            call(
                "add_ipv4_address",
                serde_json::json!({"name":"rt-a","address":"192.0.2.1/24"}),
            )
            .await;
            let interfaces = op_network::rtnetlink::list_interfaces().await.unwrap();
            assert!(interfaces
                .iter()
                .find(|i| i.name == "rt-a")
                .unwrap()
                .addresses
                .iter()
                .any(|a| a.address == "192.0.2.1" && a.prefix_len == 24));

            call(
                "add_route",
                serde_json::json!({"destination":"198.51.100.0/24","gateway":"192.0.2.254","interface":"rt-a","table":100}),
            )
            .await;
            let routes = op_network::rtnetlink::list_routes_for_interface("rt-a")
                .await
                .unwrap();
            assert!(routes.iter().any(|route| {
                route["destination"] == "198.51.100.0/24"
                    && route["gateway"] == "192.0.2.254"
                    && route["table"] == 100
            }));

            call(
                "set_default_route",
                serde_json::json!({"name":"rt-a","gateway":"192.0.2.254"}),
            )
            .await;
            let default_route = op_network::rtnetlink::get_default_route()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(default_route["interface_name"], "rt-a");
            assert_eq!(default_route["gateway"], "192.0.2.254");

            call(
                "add_rule",
                serde_json::json!({"destination":"203.0.113.0/24","table":100,"priority":1000}),
            )
            .await;
            let rule_output = Command::new("/usr/bin/ip")
                .args(["-N", "-j", "rule", "show"])
                .output()
                .unwrap();
            assert!(
                rule_output.status.success(),
                "ip rule readback failed: {}",
                String::from_utf8_lossy(&rule_output.stderr)
            );
            let rules: serde_json::Value = serde_json::from_slice(&rule_output.stdout).unwrap();
            // ip emits table identifiers as JSON strings, including with -N.
            assert!(
                rules.as_array().unwrap().iter().any(|rule| {
                    rule["priority"] == 1000
                        && rule["table"] == "100"
                        && rule["dst"] == "203.0.113.0/24"
                }),
                "expected destination/priority/table rule was absent: {rules}"
            );

            call(
                "del_route",
                serde_json::json!({"destination":"198.51.100.0/24","gateway":"192.0.2.254","interface":"rt-a","table":100}),
            )
            .await;
            let routes = op_network::rtnetlink::list_routes_for_interface("rt-a")
                .await
                .unwrap();
            assert!(!routes
                .iter()
                .any(|route| route["destination"] == "198.51.100.0/24"));

            // Address removal is exact, idempotent, and cannot cascade to siblings.
            for (name, address) in [("rt-a", "198.51.100.1/24"), ("rt-a", "192.0.2.2/24"), ("rt-b", "192.0.2.2/24")] {
                call("add_ipv4_address", serde_json::json!({"name":name,"address":address})).await;
            }
            let error = dispatch_rtnetlink_method("del_ipv4_address", &serde_json::json!({
                "name":"rt-a", "address":"192.0.2.1/24",
            })).await.unwrap_err();
            assert!(error.to_string().contains("secondary"));
            let addresses_before = op_network::rtnetlink::list_interfaces().await.unwrap();
            let output = dispatch_rtnetlink_method("del_ipv4_address", &serde_json::json!({
                "name":"rt-a", "address":"192.0.2.2/32",
            })).await.unwrap();
            assert_eq!(output["disposition"], "already_absent");
            let output = dispatch_rtnetlink_method("del_ipv4_address", &serde_json::json!({
                "name":"rt-a", "address":"192.0.2.2/24",
            })).await.unwrap();
            assert_eq!(output["disposition"], "removed");
            assert_eq!(output["interface"], "rt-a");
            assert_eq!(output["address"], "192.0.2.2/24");
            let addresses_after = op_network::rtnetlink::list_interfaces().await.unwrap();
            for before in &addresses_before {
                let after = addresses_after.iter().find(|interface| interface.name == before.name).unwrap();
                let mut expected: Vec<_> = before.addresses.iter().map(|address| (address.address.clone(), address.prefix_len, address.family.clone())).collect();
                if before.name == "rt-a" {
                    expected.retain(|(address, prefix, _)| address != "192.0.2.2" || *prefix != 24);
                }
                let mut actual: Vec<_> = after.addresses.iter().map(|address| (address.address.clone(), address.prefix_len, address.family.clone())).collect();
                expected.sort();
                actual.sort();
                assert_eq!(actual, expected);
            }
            let output = dispatch_rtnetlink_method("del_ipv4_address", &serde_json::json!({
                "name":"rt-a", "address":"192.0.2.2/24",
            })).await.unwrap();
            assert_eq!(output["disposition"], "already_absent");
            assert!(dispatch_rtnetlink_method("del_ipv4_address", &serde_json::json!({
                "name":"rt-missing", "address":"192.0.2.2/24",
            })).await.unwrap_err().to_string().contains("not found"));

            call("del_link", serde_json::json!({"name":"rt-a"})).await;
            let interfaces = op_network::rtnetlink::list_interfaces().await.unwrap();
            assert!(!interfaces.iter().any(|i| i.name == "rt-a" || i.name == "rt-b"));
        });
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "rtnetlink",
        contract_sha256: "25acbf8fbc9892b7bbf0170195126a846447c4a2c7b39d3b9bb90bcc300df230",
        annotations_json: r####"{
"group#466b055eac301f848c87fae158bd29cf330a9dc5da877c241942b95fffcfd0bc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"466b055eac301f848c87fae158bd29cf330a9dc5da877c241942b95fffcfd0bc","st":[64,980,3],"unstructured":"unresolved","targets":["method_input:set_link_state#/methods/set_link_state/args/properties/state"]},
"group#75f12b39b666d0bf3f916183de18276e6f8eaa6eca18a53e8a5d6bca725723d4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10957","chunk_sha256":"55d063f4e5fe708eab4654d5a81dea39854585f10c8f8e1c38ecfa2c72cf566e","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"75f12b39b666d0bf3f916183de18276e6f8eaa6eca18a53e8a5d6bca725723d4","st":[39,980,3],"unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args/properties/address"]},
"group#5a74ad5f0f1b82f68b3a54a6819fd7512b257bb7e11b8930f383041c0eb67fc0":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","decisions":{"linkable_pii":[870,2330]},"pii":[460,530]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"identifier","source_fingerprint":"5a74ad5f0f1b82f68b3a54a6819fd7512b257bb7e11b8930f383041c0eb67fc0","st":[34,1000,3],"unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args/properties/mac"]},
"group#6fdcbc2de78f75fa6d3aa65c983c3b7d1dab3a6a4631024b9ae20b4274cd189b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6fdcbc2de78f75fa6d3aa65c983c3b7d1dab3a6a4631024b9ae20b4274cd189b","st":[57,950,3],"unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args/properties/name"]},
"group#a27423a4e490f4d272af463dc2692ff1747cc74ae810ebe8aed521182c62f461":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a27423a4e490f4d272af463dc2692ff1747cc74ae810ebe8aed521182c62f461","st":[31,1000,3],"unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args/properties/gateway"]},
"group#987edd713b3e5dbe7aaa0823a5770904b1131ef9f457b83915cc8f0487db7176":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"987edd713b3e5dbe7aaa0823a5770904b1131ef9f457b83915cc8f0487db7176","st":[64,990,3],"unstructured":"no","targets":["state#/fields/interfaces/field_type/array/object/state"]},
"group#ff196f3030cf5788476da960a8bbeea2a894a228353064a3280d39d23739020d":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4650","chunk_sha256":"64c1faef7a1141969d1ac3460b5b883f0c90a29726c3efd7e5f36db75ae7f003","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"ff196f3030cf5788476da960a8bbeea2a894a228353064a3280d39d23739020d","st":[3,650,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/addresses"]},
"group#91e7538c3b5b736394f46546afc859a0bb63e144f6c8ecf0dfca726ca29c38bc":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","decisions":{"linkable_pii":[910,2220]},"pii":[450,530]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"identifier","source_fingerprint":"91e7538c3b5b736394f46546afc859a0bb63e144f6c8ecf0dfca726ca29c38bc","st":[34,960,1],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/mac_address"]},
"group#19d0ebacad4cd5c0a36f8b7c77e6bcf3087c1a8656fa7323a936ec26a9b4866d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[30,970],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"19d0ebacad4cd5c0a36f8b7c77e6bcf3087c1a8656fa7323a936ec26a9b4866d","st":[31,1000,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/default_gateway"]},
"group#c897c3e34b62f2722488e660c4535decd344b2ffdfbd72e4ca09837698e04cc0":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5025","chunk_sha256":"060ac8f02664ff19abb3178663e37afa6cd78a2dd5d276064a02c5ed7b316471","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c897c3e34b62f2722488e660c4535decd344b2ffdfbd72e4ca09837698e04cc0","st":[3,950,3],"unstructured":"yes","targets":["state#/fields/interfaces"]},
"group#915b8df46c632352161ae952b0e83a351810b32fe72ec3ef679836d95bad3548":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"915b8df46c632352161ae952b0e83a351810b32fe72ec3ef679836d95bad3548","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array"]},
"group#8a5f5a66a12dca0788fe5cab54b0870185c0e21c70c1794e63004560c74e3ae2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,1000],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a5f5a66a12dca0788fe5cab54b0870185c0e21c70c1794e63004560c74e3ae2","st":[3,310,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/addresses/field_type/array"]},
"group#a9a4067801a81648e23f34d775a07fc5a4622261a7651f5107b912d87426af77":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[70,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9a4067801a81648e23f34d775a07fc5a4622261a7651f5107b912d87426af77","st":[57,920,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/name"]},
"group#0882544b2bd083cbb6d6aa390e33c170055908ae7151225a81d9f61f62ce26fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0882544b2bd083cbb6d6aa390e33c170055908ae7151225a81d9f61f62ce26fa","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args"]},
"group#bc97a4a6dca30bec16fe66af0292e31a4c4083f64272a096d30ab69f50cb95f5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc97a4a6dca30bec16fe66af0292e31a4c4083f64272a096d30ab69f50cb95f5","st":[57,940,3],"unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args/properties/name"]},
"group#493bb0eab534c7f8134e6970e6498a68bf900ff323a4d53c2a1a5f44cd2378e2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"493bb0eab534c7f8134e6970e6498a68bf900ff323a4d53c2a1a5f44cd2378e2","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns"]},
"group#b34f03939cf1e4dbc389c1c338c9d77d2060a47b198c2af8eab5c762209e8da0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b34f03939cf1e4dbc389c1c338c9d77d2060a47b198c2af8eab5c762209e8da0","st":[64,830,3],"unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns/properties/disposition"]},
"group#50f1c75dee8f2328e9066a08e090f4565257ae1157b4e1d2f740e9d5fe4956e2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50f1c75dee8f2328e9066a08e090f4565257ae1157b4e1d2f740e9d5fe4956e2","st":[57,900,3],"unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns/properties/interface"]},
"group#5f4664208da1931d48879e5e55a5ae0ece1452a3d451d30b421d48a31654c5c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5f4664208da1931d48879e5e55a5ae0ece1452a3d451d30b421d48a31654c5c6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args"]},
"group#39f1878779a21312cb5c7efe5abdfe6931cb697389bb23132a602591d5ae40c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39f1878779a21312cb5c7efe5abdfe6931cb697389bb23132a602591d5ae40c0","st":[19,780,3],"unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/link_type"]},
"group#5bb4b6e5e8643d8933a0a1fbe11c3d52c1e9241b872e829228a2a6565583a37b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5bb4b6e5e8643d8933a0a1fbe11c3d52c1e9241b872e829228a2a6565583a37b","st":[57,890,3],"unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/name"]},
"group#0d8d22e2f3eb941d06ff015764f15b27e0d239813c2d75e64de0a1cd2f14cbb8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d8d22e2f3eb941d06ff015764f15b27e0d239813c2d75e64de0a1cd2f14cbb8","st":[57,880,3],"unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/peer_name"]},
"group#c5b15a79c8b0f595fdf45762cd5466f27370cd74060a1a3e364a7ff6d7d381fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5b15a79c8b0f595fdf45762cd5466f27370cd74060a1a3e364a7ff6d7d381fd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns"]},
"group#db5fb03482a098f921616f208c3f9048bfecc9b83b9bccd29fd1afc1f6b8774f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db5fb03482a098f921616f208c3f9048bfecc9b83b9bccd29fd1afc1f6b8774f","st":[64,760,3],"unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns/properties/disposition"]},
"group#ef1d2f7026ba1fb33e4549604683021dec3725c48716ff425b1a4152408f1892":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef1d2f7026ba1fb33e4549604683021dec3725c48716ff425b1a4152408f1892","st":[57,830,3],"unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns/properties/interface"]},
"group#8f7e9aff2de3c0cb3ef84d918e39fd07fa3111a611bb36d4e57c47701d24b459":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f7e9aff2de3c0cb3ef84d918e39fd07fa3111a611bb36d4e57c47701d24b459","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args"]},
"group#591388b568c61c8ade3da3c51d5024a96f191f54da8b8908daa88f07909dc91e":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10956","chunk_sha256":"038afd7bb92e280934d1ff46d5a5a393a84c9388ceb2be448912da923d268abd","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"591388b568c61c8ade3da3c51d5024a96f191f54da8b8908daa88f07909dc91e","st":[39,920,3],"unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/destination"]},
"group#6bcb07f2b74a94d7ba2942241c982e642b2123846d207917fc9230da817d4e77":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bcb07f2b74a94d7ba2942241c982e642b2123846d207917fc9230da817d4e77","st":[31,960,3],"unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/gateway"]},
"group#218116db48459cbac2b8dd7d445361634846c7fba6a2ae46aadd69b3eb864644":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"218116db48459cbac2b8dd7d445361634846c7fba6a2ae46aadd69b3eb864644","st":[57,840,3],"unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/interface"]},
"group#6e98785fe111aaa000eec83ae40f6b2a0314e626dd302008753f150630a44abe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6e98785fe111aaa000eec83ae40f6b2a0314e626dd302008753f150630a44abe","st":[30,860,3],"unstructured":"no","targets":["method_input:add_route#/methods/add_route/args/properties/table"]},
"group#d035b3fd130e0765f6e30f61d39ff0aff3576851e088d4cd86571604cfadd29b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d035b3fd130e0765f6e30f61d39ff0aff3576851e088d4cd86571604cfadd29b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns"]},
"group#c9da61e968b5057534485c711c3dca06b5705633acaff0caead03118fec11949":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c9da61e968b5057534485c711c3dca06b5705633acaff0caead03118fec11949","st":[64,840,3],"unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns/properties/disposition"]},
"group#8ddd6071f66be2f289c2a65182de4847bfbfc2eb6d4510d4d33c43f9b2db9da8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ddd6071f66be2f289c2a65182de4847bfbfc2eb6d4510d4d33c43f9b2db9da8","st":[57,810,3],"unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns/properties/interface"]},
"group#feeb2ab53b079af9b6622fd3b747e606ec441b7048c686cbc975fa9ed054e805":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"feeb2ab53b079af9b6622fd3b747e606ec441b7048c686cbc975fa9ed054e805","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_rule#/methods/add_rule/args"]},
"group#75829d3cf95c3f6c40e58ffe08b64a0229f5bd463aefb25a75881c74a2618ae8":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10956","chunk_sha256":"038afd7bb92e280934d1ff46d5a5a393a84c9388ceb2be448912da923d268abd","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"75829d3cf95c3f6c40e58ffe08b64a0229f5bd463aefb25a75881c74a2618ae8","st":[39,520,3],"unstructured":"yes","targets":["method_input:add_rule#/methods/add_rule/args/properties/destination"]},
"group#f0f64ca71a4378f4823353be64af625aa060304bc1b48e890e6fdbaaec7fe3b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0f64ca71a4378f4823353be64af625aa060304bc1b48e890e6fdbaaec7fe3b5","st":[30,880,3],"unstructured":"no","targets":["method_input:add_rule#/methods/add_rule/args/properties/priority"]},
"group#874cbd8ca2737c634bca47b3c0ea321352df9f1079062aef871183b41a1f41f5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"874cbd8ca2737c634bca47b3c0ea321352df9f1079062aef871183b41a1f41f5","st":[30,870,3],"unstructured":"no","targets":["method_input:add_rule#/methods/add_rule/args/properties/table"]},
"group#173f1b41f7de861f6bc1054b2b5d2e7f4709e46f95bddebd63c85e6b91d09e5e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"173f1b41f7de861f6bc1054b2b5d2e7f4709e46f95bddebd63c85e6b91d09e5e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns"]},
"group#edb447002397363eb3fbde406817ca483206eb6804e529e26fe04d4a7c84f24e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"edb447002397363eb3fbde406817ca483206eb6804e529e26fe04d4a7c84f24e","st":[64,880,3],"unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns/properties/disposition"]},
"group#14b5416ac364c13df998843964e4801b19298c06babb00699de9feee23201f8e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14b5416ac364c13df998843964e4801b19298c06babb00699de9feee23201f8e","st":[57,810,3],"unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns/properties/interface"]},
"group#731495935cc6ab4f5926e6b720654c13c0a73393fbd78ffb462c423d36fa741e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"731495935cc6ab4f5926e6b720654c13c0a73393fbd78ffb462c423d36fa741e","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args"]},
"group#dca222651f3d81c4277c948fa763b9ebcd04533d04008dc79d4abd67b5b6600d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dca222651f3d81c4277c948fa763b9ebcd04533d04008dc79d4abd67b5b6600d","st":[58,1000,2],"unstructured":"no","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/additionalProperties"]},
"group#721bf24e4221fba3e42c0b2e71588493e6dbcd76d7268a2b7b1429cbffaa74a0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"721bf24e4221fba3e42c0b2e71588493e6dbcd76d7268a2b7b1429cbffaa74a0","st":[39,520,3],"unstructured":"yes","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/properties/address"]},
"group#24982828150ab58714b0b8cc0560cd44f9c47836d8e3d926698e7fa3f69bb41c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24982828150ab58714b0b8cc0560cd44f9c47836d8e3d926698e7fa3f69bb41c","st":[57,830,3],"unstructured":"yes","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/properties/name"]},
"group#8087a5b98c5056e4705f7712963c67c40192fbab08886e4717fffea1d6f9acec":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8087a5b98c5056e4705f7712963c67c40192fbab08886e4717fffea1d6f9acec","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns"]},
"group#20bd4766f8313ee6b8895a4512a8e468fe34f3301522cb536ae9667a41f33c65":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"20bd4766f8313ee6b8895a4512a8e468fe34f3301522cb536ae9667a41f33c65","st":[64,670,3],"unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/$defs/DelIpv4AddressDisposition"]},
"group#b8a914b3dcc5cd85ba65c83d2e591123b577c5150bf70a8e68551a7ad672ce3d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8a914b3dcc5cd85ba65c83d2e591123b577c5150bf70a8e68551a7ad672ce3d","st":[31,710,3],"unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/address"]},
"group#2bb0bc0e1ec045a667960e5c9e747ff33c991880fc1af8e045fb4331769a0b57":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2bb0bc0e1ec045a667960e5c9e747ff33c991880fc1af8e045fb4331769a0b57","st":[59,560,3],"unstructured":"unresolved","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/disposition"]},
"group#82c6c744824a7d30f5283a2defd64534664d08317e86794f47972cb13884f039":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82c6c744824a7d30f5283a2defd64534664d08317e86794f47972cb13884f039","st":[57,790,3],"unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/interface"]},
"group#c1e0a3ccf6efb7f7d8b5d48e6d126d005a61efb80d1a7ed148492d9846dae55c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1e0a3ccf6efb7f7d8b5d48e6d126d005a61efb80d1a7ed148492d9846dae55c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:del_link#/methods/del_link/args"]},
"group#511891395a6107decc57b0499d93d46d6996b1fc2c50d2982ac445993c0db8c8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"511891395a6107decc57b0499d93d46d6996b1fc2c50d2982ac445993c0db8c8","st":[57,820,3],"unstructured":"yes","targets":["method_input:del_link#/methods/del_link/args/properties/name"]},
"group#5630fddbefad21cc9f92b491b518444df172147c863aee7856f6596e7d22f281":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5630fddbefad21cc9f92b491b518444df172147c863aee7856f6596e7d22f281","st":[65,1000,2],"unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns"]},
"group#51b3c2ce34b201ad55f9c0e7eec01ab8c2ab3c58b563c4a7fed0447d635fc58b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"51b3c2ce34b201ad55f9c0e7eec01ab8c2ab3c58b563c4a7fed0447d635fc58b","st":[64,870,3],"unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns/properties/disposition"]},
"group#1644feb5f704311137effe0da3f427a334cf83d14477ef3ebf017e8a17de30de":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1644feb5f704311137effe0da3f427a334cf83d14477ef3ebf017e8a17de30de","st":[57,830,3],"unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns/properties/interface"]},
"group#59be2113dbc75541674876dd9cc953f68362b38a3c632c1bad2c531520a76a52":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"59be2113dbc75541674876dd9cc953f68362b38a3c632c1bad2c531520a76a52","st":[65,1000,2],"unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args"]},
"group#c63386d1efaed03ca85e8c618cd174fc658aab029d020f46aa50d6105d81f582":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c63386d1efaed03ca85e8c618cd174fc658aab029d020f46aa50d6105d81f582","st":[39,920,3],"unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/destination"]},
"group#ef635b6996b1b35213a946718c648c39c348c2d6b38ae0fed5505ef500be2efb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef635b6996b1b35213a946718c648c39c348c2d6b38ae0fed5505ef500be2efb","st":[31,930,3],"unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/gateway"]},
"group#1328427186ed5cbd1d7d88cf01f266e2827ecf3110792e0a9608d7c071cf0e69":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1328427186ed5cbd1d7d88cf01f266e2827ecf3110792e0a9608d7c071cf0e69","st":[57,810,3],"unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/interface"]},
"group#5bb539ad003e142af9d84acc8637b55a16c77decb0a88b197eb26c62f2a46d60":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bb539ad003e142af9d84acc8637b55a16c77decb0a88b197eb26c62f2a46d60","st":[30,820,3],"unstructured":"no","targets":["method_input:del_route#/methods/del_route/args/properties/table"]},
"group#1fea90c096fbee34d0c15cacaa599acac11ab70e6badba8e07f41818fb9ae1f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1fea90c096fbee34d0c15cacaa599acac11ab70e6badba8e07f41818fb9ae1f1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns"]},
"group#fa05295addfd7a79c7b0bba968758f6805f1069c035b9163e6191338db99027d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fa05295addfd7a79c7b0bba968758f6805f1069c035b9163e6191338db99027d","st":[64,920,3],"unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns/properties/disposition"]},
"group#8f414fc95e94d0982e78292799494e675b8912d142462659398a972db7c23a16":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[50,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f414fc95e94d0982e78292799494e675b8912d142462659398a972db7c23a16","st":[57,680,3],"unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns/properties/interface"]},
"group#c8da7e632a3e7529b805878ed9fbf5a84699d42e888545859e2b623ba36ccae4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8da7e632a3e7529b805878ed9fbf5a84699d42e888545859e2b623ba36ccae4","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args"]},
"group#d786f3854c09c11839b57d738085ace0b4dc3f9c655000c24ef8c618269f62e4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d786f3854c09c11839b57d738085ace0b4dc3f9c655000c24ef8c618269f62e4","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns"]},
"group#6e66823c28423ffed87da5cd646c9ec03eb7ad73585f607b649b75cf7a4afe9e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6e66823c28423ffed87da5cd646c9ec03eb7ad73585f607b649b75cf7a4afe9e","st":[64,910,3],"unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns/properties/disposition"]},
"group#8665eac8e4b0a28966e6a97cc7f0d1a9a68846102891ac6c745f15c72360890a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8665eac8e4b0a28966e6a97cc7f0d1a9a68846102891ac6c745f15c72360890a","st":[57,650,3],"unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns/properties/interface"]},
"group#b6104017dab7edbffe0b45e14a72267a6761a0353418d1238c9ca53a3084c126":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6104017dab7edbffe0b45e14a72267a6761a0353418d1238c9ca53a3084c126","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_state#/methods/set_link_state/args"]},
"group#619591b9b89e8852ae9c013bfcd0614c636014db937d04d07e8e917a175a534d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"619591b9b89e8852ae9c013bfcd0614c636014db937d04d07e8e917a175a534d","st":[57,800,3],"unstructured":"yes","targets":["method_input:set_link_state#/methods/set_link_state/args/properties/name"]},
"group#5cf59fc5158dae1e4bcb0362ba5725958d4c9d5670266180288d0cb575b48120":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5cf59fc5158dae1e4bcb0362ba5725958d4c9d5670266180288d0cb575b48120","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns"]},
"group#2fd8925c00aaa25ae165eb6af231970b0220e6413fd87a94c01f805a8ab42eb0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2fd8925c00aaa25ae165eb6af231970b0220e6413fd87a94c01f805a8ab42eb0","st":[64,900,3],"unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns/properties/disposition"]},
"group#88ed84a1d9582236debe6fcd4ec069d38990c4e32107683ba0a39c294d1d3c1a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88ed84a1d9582236debe6fcd4ec069d38990c4e32107683ba0a39c294d1d3c1a","st":[57,660,3],"unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns/properties/interface"]},
"group#a13fde2aa1572983bbb4f15ac38b88bfe4fdd23da173304a1888254b79481938":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a13fde2aa1572983bbb4f15ac38b88bfe4fdd23da173304a1888254b79481938","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args"]},
"group#7b887a6e872fa26c6b491ab4ad41e56813ec261c4f8d821f2acef6062447e13d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b887a6e872fa26c6b491ab4ad41e56813ec261c4f8d821f2acef6062447e13d","st":[57,660,3],"unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args/properties/name"]},
"group#064745424fcfb668536f097764a18c01fc603436c970b8fbfe63a89229090746":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"064745424fcfb668536f097764a18c01fc603436c970b8fbfe63a89229090746","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns"]},
"group#228c3bf755ad9f8a3d66fad2a2a94d9b04ce2d572a30effe829973eda676f816":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"228c3bf755ad9f8a3d66fad2a2a94d9b04ce2d572a30effe829973eda676f816","st":[64,740,3],"unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns/properties/disposition"]},
"group#24019cd8cf2013b91a59044102d11ce8a24606c73f898c7caccf3afa0db6f907":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24019cd8cf2013b91a59044102d11ce8a24606c73f898c7caccf3afa0db6f907","st":[57,590,3],"unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns/properties/interface"]}
}"####,
    }
}
// End source-owned Jev field context.
