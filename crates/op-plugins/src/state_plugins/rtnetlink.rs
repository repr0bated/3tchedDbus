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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eef7bafee9889fabf9710588aed666083bf0b96ab3163ed0994a04789003c8ca","unstructured":"unresolved"} */ /// Desired state: "up" or "down"
    pub state: String,
}

/// add_ipv4_address method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddIpv4AddressInput {
    /// Interface name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10957","chunk_sha256":"55d063f4e5fe708eab4654d5a81dea39854585f10c8f8e1c38ecfa2c72cf566e","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0900633fe409d2ac4c55d8e52197735bc8dd61ff705c1b5a3a7a2d35b1583222","unstructured":"yes"} */ /// IP address (CIDR notation, e.g. "10.0.0.1/24")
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","decisions":{"linkable_pii":[870,2330]},"pii":[460,530]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"identifier","source_fingerprint":"18b2abd3a87545d4d0ac28d2a9c2829b029601479b2eae3ae2b6dc4e92e4169c","unstructured":"yes"} */ /// MAC address
    pub mac: String,
}

/// set_default_route method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SetDefaultRouteInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"086078ee4cfebcc424f0eb0529cfdc6a2ab649bda0749f574932f76b39da0b2b","unstructured":"yes"} */ /// Interface name for default route
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dc38e913c6bcd236d1e9406b7ad100002a5aa908e097563b8292e5d7fd56345f","unstructured":"yes"} */ /// Gateway IP address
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
"group#eef7bafee9889fabf9710588aed666083bf0b96ab3163ed0994a04789003c8ca":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eef7bafee9889fabf9710588aed666083bf0b96ab3163ed0994a04789003c8ca","unstructured":"unresolved","targets":["method_input:set_link_state#/methods/set_link_state/args/properties/state"]},
"group#0900633fe409d2ac4c55d8e52197735bc8dd61ff705c1b5a3a7a2d35b1583222":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10957","chunk_sha256":"55d063f4e5fe708eab4654d5a81dea39854585f10c8f8e1c38ecfa2c72cf566e","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0900633fe409d2ac4c55d8e52197735bc8dd61ff705c1b5a3a7a2d35b1583222","unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args/properties/address"]},
"group#18b2abd3a87545d4d0ac28d2a9c2829b029601479b2eae3ae2b6dc4e92e4169c":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","decisions":{"linkable_pii":[870,2330]},"pii":[460,530]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"identifier","source_fingerprint":"18b2abd3a87545d4d0ac28d2a9c2829b029601479b2eae3ae2b6dc4e92e4169c","unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args/properties/mac"]},
"group#086078ee4cfebcc424f0eb0529cfdc6a2ab649bda0749f574932f76b39da0b2b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"086078ee4cfebcc424f0eb0529cfdc6a2ab649bda0749f574932f76b39da0b2b","unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args/properties/name"]},
"group#dc38e913c6bcd236d1e9406b7ad100002a5aa908e097563b8292e5d7fd56345f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dc38e913c6bcd236d1e9406b7ad100002a5aa908e097563b8292e5d7fd56345f","unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args/properties/gateway"]},
"group#64890184c36dbf4fe80a32b80c32f78f89a44b01f399e7a5a09c3c9384e7868b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64890184c36dbf4fe80a32b80c32f78f89a44b01f399e7a5a09c3c9384e7868b","unstructured":"no","targets":["state#/fields/interfaces/field_type/array/object/state"]},
"group#b4016e84c091ce768d132242bae6db9bdbac325fc69e1c21b33472ca5712aa3b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4650","chunk_sha256":"64c1faef7a1141969d1ac3460b5b883f0c90a29726c3efd7e5f36db75ae7f003","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b4016e84c091ce768d132242bae6db9bdbac325fc69e1c21b33472ca5712aa3b","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/addresses"]},
"group#980c4267f75efc07b1c94352aca66859336e355f75dae20434fcee085daaabf4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","decisions":{"linkable_pii":[910,2220]},"pii":[450,530]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"identifier","source_fingerprint":"980c4267f75efc07b1c94352aca66859336e355f75dae20434fcee085daaabf4","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/mac_address"]},
"group#69dcaff995044029d2b420d48b1ffa136bdd56c34580a0b6a0d5a9dd26e36259":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[30,970],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"69dcaff995044029d2b420d48b1ffa136bdd56c34580a0b6a0d5a9dd26e36259","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/default_gateway"]},
"group#9ecfec4b3ffe43bd1bd7875e2350f6838d565c10cfc8c0fad4cf4075b3ff4577":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5025","chunk_sha256":"060ac8f02664ff19abb3178663e37afa6cd78a2dd5d276064a02c5ed7b316471","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9ecfec4b3ffe43bd1bd7875e2350f6838d565c10cfc8c0fad4cf4075b3ff4577","unstructured":"yes","targets":["state#/fields/interfaces"]},
"group#2e5caa63689f28be74d0d02570c69d2b4fa6181320a4435ce31a672178a03775":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2e5caa63689f28be74d0d02570c69d2b4fa6181320a4435ce31a672178a03775","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array"]},
"group#5a88d31514435cfc3bca8bf57f42fd6a0f7ad18f561ae506dde52d8a8ed37876":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,1000],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a88d31514435cfc3bca8bf57f42fd6a0f7ad18f561ae506dde52d8a8ed37876","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/addresses/field_type/array"]},
"group#11fd3ea2f013dafc5005ae783a5aae8aa71b7b4f0e0e9f4ebb17a2b617fd69ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[70,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11fd3ea2f013dafc5005ae783a5aae8aa71b7b4f0e0e9f4ebb17a2b617fd69ef","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/name"]},
"group#f89d07ee57f989a9389a61836d68da5482ae1a48b38365cece762ac0b0cb702c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f89d07ee57f989a9389a61836d68da5482ae1a48b38365cece762ac0b0cb702c","unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args"]},
"group#68c71e4e56485747dd6a2d191ad73f1aa94157ce585417804d141fd723bfb4a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68c71e4e56485747dd6a2d191ad73f1aa94157ce585417804d141fd723bfb4a4","unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args/properties/name"]},
"group#875f0b856d824cf4d4f8a366e042d4a5f452a76f3169d5b7d1bdc140b62472c4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"875f0b856d824cf4d4f8a366e042d4a5f452a76f3169d5b7d1bdc140b62472c4","unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns"]},
"group#0d7685099c871a86e26704f98f1a5a9ff3d8ba3630b3cb88c61fbdd0cc608f9a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0d7685099c871a86e26704f98f1a5a9ff3d8ba3630b3cb88c61fbdd0cc608f9a","unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns/properties/disposition"]},
"group#8951784f9fa44db0ae58ef126c966b3a7187209830128448b485aad278fe0901":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8951784f9fa44db0ae58ef126c966b3a7187209830128448b485aad278fe0901","unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns/properties/interface"]},
"group#2e2864fea6e6e74f81cfe6c07d11d9e71745336d25abb3f3ad934b8afaebcb26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2e2864fea6e6e74f81cfe6c07d11d9e71745336d25abb3f3ad934b8afaebcb26","unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args"]},
"group#bb0ddb480b66c77b1108f631a37ee09dc53af37ddfe54616106b6b58e22cbea7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb0ddb480b66c77b1108f631a37ee09dc53af37ddfe54616106b6b58e22cbea7","unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/link_type"]},
"group#805f33790544b595404577cb0c8c1c6b22e1c5735ae4d638a54b63d969538cd2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"805f33790544b595404577cb0c8c1c6b22e1c5735ae4d638a54b63d969538cd2","unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/name"]},
"group#4b42c307a235e52bdfe16ddf0782417c703fcdbc73d96005aa920c507c86baa9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b42c307a235e52bdfe16ddf0782417c703fcdbc73d96005aa920c507c86baa9","unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/peer_name"]},
"group#4679b7ad19bacd5a535750a6616272d009a38ffe2b4c7bb962f68a70cc836e0e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4679b7ad19bacd5a535750a6616272d009a38ffe2b4c7bb962f68a70cc836e0e","unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns"]},
"group#d16523511bd78842a60695029212435d80c687fa80da9423afeeca89820cc0ee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d16523511bd78842a60695029212435d80c687fa80da9423afeeca89820cc0ee","unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns/properties/disposition"]},
"group#36bbdef28715c0e6c82dd14accced04a1492d251221151e0e4aa1f406aaeddc2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36bbdef28715c0e6c82dd14accced04a1492d251221151e0e4aa1f406aaeddc2","unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns/properties/interface"]},
"group#6a0f7b731e3db8f8f5dbd38e721980964eea840dde1e79efc8a18553156ab23e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6a0f7b731e3db8f8f5dbd38e721980964eea840dde1e79efc8a18553156ab23e","unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args"]},
"group#e79ad5600b79b5ee6123af7c0558bbeb95dcd063ea37ae575e35659e1e8799bc":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10956","chunk_sha256":"038afd7bb92e280934d1ff46d5a5a393a84c9388ceb2be448912da923d268abd","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e79ad5600b79b5ee6123af7c0558bbeb95dcd063ea37ae575e35659e1e8799bc","unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/destination"]},
"group#727b6c16e95679a69cbe5755efbaf25dc4d4b2d9eb2c374cca2e2c10ee813224":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"727b6c16e95679a69cbe5755efbaf25dc4d4b2d9eb2c374cca2e2c10ee813224","unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/gateway"]},
"group#e07ce03b0dbae700f3bcfb4a078ed41dfa1e0e9d34059a584e1d91c3e8938908":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e07ce03b0dbae700f3bcfb4a078ed41dfa1e0e9d34059a584e1d91c3e8938908","unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/interface"]},
"group#aefd8c8d93053adbadba51b91a6e9fb39c8a53ea593928b878d5e50034caaf52":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aefd8c8d93053adbadba51b91a6e9fb39c8a53ea593928b878d5e50034caaf52","unstructured":"no","targets":["method_input:add_route#/methods/add_route/args/properties/table"]},
"group#726d588e3e52b09a0666929f6c275ae004a21f554614112f1c44d77a53983afc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"726d588e3e52b09a0666929f6c275ae004a21f554614112f1c44d77a53983afc","unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns"]},
"group#a84c571a9298f74bd5c478b2370f86a70bc3908c2f5e615ecd3c5be7406903ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a84c571a9298f74bd5c478b2370f86a70bc3908c2f5e615ecd3c5be7406903ad","unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns/properties/disposition"]},
"group#b4cbcae7006e968f0d9deaaf8863ac6b3199a830b52a272caee3931472f7cc63":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4cbcae7006e968f0d9deaaf8863ac6b3199a830b52a272caee3931472f7cc63","unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns/properties/interface"]},
"group#727cacec9342a86c846194f55c3ee76a8969044a381179e7514ea5d696bc16b4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"727cacec9342a86c846194f55c3ee76a8969044a381179e7514ea5d696bc16b4","unstructured":"yes","targets":["method_input:add_rule#/methods/add_rule/args"]},
"group#021c7640a55d9815ba472262916127df9b7731f6ab2ed6bcc5eee7ab85313cc4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10956","chunk_sha256":"038afd7bb92e280934d1ff46d5a5a393a84c9388ceb2be448912da923d268abd","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"021c7640a55d9815ba472262916127df9b7731f6ab2ed6bcc5eee7ab85313cc4","unstructured":"yes","targets":["method_input:add_rule#/methods/add_rule/args/properties/destination"]},
"group#580dca01c74c9d929b0a52e1aec9f502bca83678a247f2358b84117f5d38e6a2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"580dca01c74c9d929b0a52e1aec9f502bca83678a247f2358b84117f5d38e6a2","unstructured":"no","targets":["method_input:add_rule#/methods/add_rule/args/properties/priority"]},
"group#5ab54ed604143ce3229f2d079230b08016dbbd8da2397dc79bfb1ad99358ade7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ab54ed604143ce3229f2d079230b08016dbbd8da2397dc79bfb1ad99358ade7","unstructured":"no","targets":["method_input:add_rule#/methods/add_rule/args/properties/table"]},
"group#c45e36328965acbf9b02fbf4405be82a773ca02e77239b518d9d876290cf4911":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c45e36328965acbf9b02fbf4405be82a773ca02e77239b518d9d876290cf4911","unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns"]},
"group#ee5f7489766cf2f7450f7ac5475bb624554066a4cadfa91bbcf8660ef1cd3a7e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ee5f7489766cf2f7450f7ac5475bb624554066a4cadfa91bbcf8660ef1cd3a7e","unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns/properties/disposition"]},
"group#3656a60d78df10c488dd4ebfab5aa2e2c1e08f892dcb3568ec1c68f1ad008829":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3656a60d78df10c488dd4ebfab5aa2e2c1e08f892dcb3568ec1c68f1ad008829","unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns/properties/interface"]},
"group#a965c58f9a30254ece31a6b9e5f390e0fb336ec2c92a2f7c1079f6cbee8ecf8b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a965c58f9a30254ece31a6b9e5f390e0fb336ec2c92a2f7c1079f6cbee8ecf8b","unstructured":"unresolved","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args"]},
"group#79028a597bdc63f7e51f44662ef7c7531990b4060a4efdb2ed26e8ac5d0df022":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79028a597bdc63f7e51f44662ef7c7531990b4060a4efdb2ed26e8ac5d0df022","unstructured":"no","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/additionalProperties"]},
"group#1fd2e4e4b3de82fc81d762cd8c443042b5936e6108f0f112c4e8a74912fc79ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fd2e4e4b3de82fc81d762cd8c443042b5936e6108f0f112c4e8a74912fc79ae","unstructured":"yes","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/properties/address"]},
"group#ae7afde2ebce9e0c8bfd2c69a8f2313f79a4ebacae256f11b442bfa989ac381f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae7afde2ebce9e0c8bfd2c69a8f2313f79a4ebacae256f11b442bfa989ac381f","unstructured":"yes","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/properties/name"]},
"group#b1225ee29076cb7057a4527069c6c19896a2df261e22743b7e863da4f39cb92e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1225ee29076cb7057a4527069c6c19896a2df261e22743b7e863da4f39cb92e","unstructured":"unresolved","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns"]},
"group#16db8c46e28d1cdfad1409bc60db8c527dc1683284ce0163fca73a503ab07f71":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"16db8c46e28d1cdfad1409bc60db8c527dc1683284ce0163fca73a503ab07f71","unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/$defs/DelIpv4AddressDisposition"]},
"group#5d5f52a31b04fa2a6fc4ab98a553a6fbdb2071bb3ef8d87e90a69ff2e9280744":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d5f52a31b04fa2a6fc4ab98a553a6fbdb2071bb3ef8d87e90a69ff2e9280744","unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/address"]},
"group#a910c53fb1fb2296ab4b9d805f99c959c6b9ad3e4cd7b5ff63a059ecb09e2aac":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a910c53fb1fb2296ab4b9d805f99c959c6b9ad3e4cd7b5ff63a059ecb09e2aac","unstructured":"unresolved","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/disposition"]},
"group#f03502fb3132afa50fc242827a73289cab1391cd54501e3f2797a5e5909bc571":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f03502fb3132afa50fc242827a73289cab1391cd54501e3f2797a5e5909bc571","unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/interface"]},
"group#63924bb4f9bf1603398a913b8d3b83036c78939221324addfc5dd9daf1c0843d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"63924bb4f9bf1603398a913b8d3b83036c78939221324addfc5dd9daf1c0843d","unstructured":"yes","targets":["method_input:del_link#/methods/del_link/args"]},
"group#1de76867f36ae7fdf748a61aec3a906b53eaf53ff99063e4dba41d236590887a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1de76867f36ae7fdf748a61aec3a906b53eaf53ff99063e4dba41d236590887a","unstructured":"yes","targets":["method_input:del_link#/methods/del_link/args/properties/name"]},
"group#e9bae6c8a9e9a8b5dd7731da6fd9ba6e9da1ce36a67b71dff7a04bb0ffc94061":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e9bae6c8a9e9a8b5dd7731da6fd9ba6e9da1ce36a67b71dff7a04bb0ffc94061","unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns"]},
"group#10b570cd6527945d0665ce868c4935ed5177108d4882c2450da9ee8a90e20088":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"10b570cd6527945d0665ce868c4935ed5177108d4882c2450da9ee8a90e20088","unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns/properties/disposition"]},
"group#b1e3bacbbed40dacdaafef39d764ce6869b0c909e794964b8c8128716b614bc6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1e3bacbbed40dacdaafef39d764ce6869b0c909e794964b8c8128716b614bc6","unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns/properties/interface"]},
"group#0c6d7b6f3b211a4bfacc78351e89357371fbce717392c4d3ecf6da77c2a81d0b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0c6d7b6f3b211a4bfacc78351e89357371fbce717392c4d3ecf6da77c2a81d0b","unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args"]},
"group#ea97d8c834ba9a9b8b27468249d98edfeb9ef3086b34dcb8996358a5afa95370":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea97d8c834ba9a9b8b27468249d98edfeb9ef3086b34dcb8996358a5afa95370","unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/destination"]},
"group#ebc0254203c3e5f882f79fdd412130f617683d39bf26df7a218c22c123349a1d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebc0254203c3e5f882f79fdd412130f617683d39bf26df7a218c22c123349a1d","unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/gateway"]},
"group#7e5599c4b153b2eb4cefeb3972598ce081c152fab169d2563db726d5fdd3d351":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e5599c4b153b2eb4cefeb3972598ce081c152fab169d2563db726d5fdd3d351","unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/interface"]},
"group#d5e3b60b011cb734d78fd5a71171c52a6302381cd4218cd4df8a125b8831502a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5e3b60b011cb734d78fd5a71171c52a6302381cd4218cd4df8a125b8831502a","unstructured":"no","targets":["method_input:del_route#/methods/del_route/args/properties/table"]},
"group#61df44d8a9df825c19fa2686bd0c7645fc6d52d5b64c8f5345f192993221ccb9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61df44d8a9df825c19fa2686bd0c7645fc6d52d5b64c8f5345f192993221ccb9","unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns"]},
"group#54cf024b653cd48cf293711bc3f636f38c5b22c145aab6f59f2c67e714c20e93":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"54cf024b653cd48cf293711bc3f636f38c5b22c145aab6f59f2c67e714c20e93","unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns/properties/disposition"]},
"group#67f7128d0283e034f2121a42521d08598bbac306946dff7c0be286cd41b39c97":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[50,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67f7128d0283e034f2121a42521d08598bbac306946dff7c0be286cd41b39c97","unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns/properties/interface"]},
"group#8442915b84516cc0181c007ad05ccbd0afe406fbdeddd5a78a045d9d58e5109c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8442915b84516cc0181c007ad05ccbd0afe406fbdeddd5a78a045d9d58e5109c","unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args"]},
"group#7c6897bb2d95dd8004de419f58e96d759dd4cc256dbb93fb26db24e951850d66":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c6897bb2d95dd8004de419f58e96d759dd4cc256dbb93fb26db24e951850d66","unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns"]},
"group#e054771634a0996af05b08c5c4b75a73380bf95e0681980f6f9f89a69f49a69f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e054771634a0996af05b08c5c4b75a73380bf95e0681980f6f9f89a69f49a69f","unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns/properties/disposition"]},
"group#445776f29d6182a4543b97d71d3d181ba2543262aee8cdc6f840e22a27ee1f26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"445776f29d6182a4543b97d71d3d181ba2543262aee8cdc6f840e22a27ee1f26","unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns/properties/interface"]},
"group#4e04925531d3913ec6a7019f526870545e98195cf8df2598692088602512fcbb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e04925531d3913ec6a7019f526870545e98195cf8df2598692088602512fcbb","unstructured":"yes","targets":["method_input:set_link_state#/methods/set_link_state/args"]},
"group#254acc25b4512ece348b6b6802f3a2cf59056113da7ad6b82333b9a82b8a3818":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"254acc25b4512ece348b6b6802f3a2cf59056113da7ad6b82333b9a82b8a3818","unstructured":"yes","targets":["method_input:set_link_state#/methods/set_link_state/args/properties/name"]},
"group#cd20997edec494a32580ab43b6f2e0904032aa58773f38ff32f2c5984a3bc9d5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd20997edec494a32580ab43b6f2e0904032aa58773f38ff32f2c5984a3bc9d5","unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns"]},
"group#98e144e2609f7ef21d9259a580856385b3a0f0f78e6481b3cd8962513a567ab2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"98e144e2609f7ef21d9259a580856385b3a0f0f78e6481b3cd8962513a567ab2","unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns/properties/disposition"]},
"group#3340a50cb279587e87ffa7157185d94e43c7f31afe46e51e4bbddeeef6f47f4f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3340a50cb279587e87ffa7157185d94e43c7f31afe46e51e4bbddeeef6f47f4f","unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns/properties/interface"]},
"group#a4b233c9fd31789666b716b62357e421286222efdd6c097d12a90e68d5f1dcca":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4b233c9fd31789666b716b62357e421286222efdd6c097d12a90e68d5f1dcca","unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args"]},
"group#09735e8825b2b754d749c2aab4f1ea5350ffe3be8498fa9e2db71333f27eaf79":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09735e8825b2b754d749c2aab4f1ea5350ffe3be8498fa9e2db71333f27eaf79","unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args/properties/name"]},
"group#53d2460be05d3aa3f43b5d7e4cf7e2596b1ae9d132fe3953ffb830c1c68ba5e1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"53d2460be05d3aa3f43b5d7e4cf7e2596b1ae9d132fe3953ffb830c1c68ba5e1","unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns"]},
"group#25b1d127e42484ef398515531b9af4d73c3f5387d882f38683cc3d9f6833829f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25b1d127e42484ef398515531b9af4d73c3f5387d882f38683cc3d9f6833829f","unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns/properties/disposition"]},
"group#4d125e9208c27702adf4859ac9972e57f4e183f604db63159bbbf5cad94a405d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d125e9208c27702adf4859ac9972e57f4e183f604db63159bbbf5cad94a405d","unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns/properties/interface"]}
}"####,
    }
}
// End source-owned Jev field context.
