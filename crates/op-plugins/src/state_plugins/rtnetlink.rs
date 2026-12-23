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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c5d03f207f4d4ff8bcd86824240dd6c3574e8669cf4c5a5c91eb47ed66d46606","st":[64,980,3],"unstructured":"unresolved","semantic_type_hint":"status"} */ /// Desired state: "up" or "down"
    pub state: String,
}

/// add_ipv4_address method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddIpv4AddressInput {
    /// Interface name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10957","chunk_sha256":"55d063f4e5fe708eab4654d5a81dea39854585f10c8f8e1c38ecfa2c72cf566e","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"20509aa8a43ea2c655ac5e5361a81bef88d47bbfb296520cb7d381f023aa9581","st":[39,980,3],"unstructured":"yes","semantic_type_hint":"network_prefix"} */ /// IP address (CIDR notation, e.g. "10.0.0.1/24")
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","decisions":{"linkable_pii":[870,2330]},"pii":[460,530]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"identifier","source_fingerprint":"c8968cd18a540882c8547d4c3e610b207b843da875c6cd61589890da255585df","st":[34,1000,3],"unstructured":"yes","semantic_type_hint":"mac_address"} */ /// MAC address
    pub mac: String,
}

/// set_default_route method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SetDefaultRouteInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb3110f9a109709c145712fe568b14f81e6ba017090b55c6d8e5ba4847c4f013","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Interface name for default route
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6038cc323cfef3992c1293f7ac58d431c2ea63099ee202bd87bcaf49b4102aea","st":[31,1000,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ /// Gateway IP address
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
"group#c5d03f207f4d4ff8bcd86824240dd6c3574e8669cf4c5a5c91eb47ed66d46606":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c5d03f207f4d4ff8bcd86824240dd6c3574e8669cf4c5a5c91eb47ed66d46606","st":[64,980,3],"unstructured":"unresolved","targets":["method_input:set_link_state#/methods/set_link_state/args/properties/state"]},
"group#20509aa8a43ea2c655ac5e5361a81bef88d47bbfb296520cb7d381f023aa9581":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10957","chunk_sha256":"55d063f4e5fe708eab4654d5a81dea39854585f10c8f8e1c38ecfa2c72cf566e","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"20509aa8a43ea2c655ac5e5361a81bef88d47bbfb296520cb7d381f023aa9581","st":[39,980,3],"unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args/properties/address"]},
"group#c8968cd18a540882c8547d4c3e610b207b843da875c6cd61589890da255585df":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","decisions":{"linkable_pii":[870,2330]},"pii":[460,530]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"identifier","source_fingerprint":"c8968cd18a540882c8547d4c3e610b207b843da875c6cd61589890da255585df","st":[34,1000,3],"unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args/properties/mac"]},
"group#bb3110f9a109709c145712fe568b14f81e6ba017090b55c6d8e5ba4847c4f013":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb3110f9a109709c145712fe568b14f81e6ba017090b55c6d8e5ba4847c4f013","st":[57,950,3],"unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args/properties/name"]},
"group#6038cc323cfef3992c1293f7ac58d431c2ea63099ee202bd87bcaf49b4102aea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6038cc323cfef3992c1293f7ac58d431c2ea63099ee202bd87bcaf49b4102aea","st":[31,1000,3],"unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args/properties/gateway"]},
"group#466bc7111e6c9d0d1503217c1af83a6ee5dbc5ac373d0ba59703f573af4a012b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"466bc7111e6c9d0d1503217c1af83a6ee5dbc5ac373d0ba59703f573af4a012b","st":[64,990,3],"unstructured":"no","targets":["state#/fields/interfaces/field_type/array/object/state"]},
"group#43edc877f343ed8adce5cff220fec452c2bd6c4ed68a980609b01b90c2608e50":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4650","chunk_sha256":"64c1faef7a1141969d1ac3460b5b883f0c90a29726c3efd7e5f36db75ae7f003","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","pii":[360,640]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"43edc877f343ed8adce5cff220fec452c2bd6c4ed68a980609b01b90c2608e50","st":[3,650,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/addresses"]},
"group#43d8536006dcddcf013356c3879f13c382867f9c01b614fe3df47ba90ad9125b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","decisions":{"linkable_pii":[910,2220]},"pii":[450,530]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"identifier","source_fingerprint":"43d8536006dcddcf013356c3879f13c382867f9c01b614fe3df47ba90ad9125b","st":[34,960,1],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/mac_address"]},
"group#f326fb2726990bb457a810d724556fa839d474503e33b18c0cfa1d35a8766b4c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[30,970],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f326fb2726990bb457a810d724556fa839d474503e33b18c0cfa1d35a8766b4c","st":[31,1000,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/default_gateway"]},
"group#0f072b1fdb343728af9924d3053515520b2efc6e7b8d6952792b794505d4fcd6":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5025","chunk_sha256":"060ac8f02664ff19abb3178663e37afa6cd78a2dd5d276064a02c5ed7b316471","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0f072b1fdb343728af9924d3053515520b2efc6e7b8d6952792b794505d4fcd6","st":[3,950,3],"unstructured":"yes","targets":["state#/fields/interfaces"]},
"group#655befbb4e5f4768fb7ff579b0fe6d3b2f6f5bdc71f60e300bba0a754ecb629f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"655befbb4e5f4768fb7ff579b0fe6d3b2f6f5bdc71f60e300bba0a754ecb629f","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array"]},
"group#6c50b0318550755978b3945e567a3247b21e665d0376e179822b2697071a2647":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,1000],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c50b0318550755978b3945e567a3247b21e665d0376e179822b2697071a2647","st":[3,310,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/addresses/field_type/array"]},
"group#67ab3dac2ef38359a36887eb051df247187240c188ecbe25cf269d50730215d1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[70,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67ab3dac2ef38359a36887eb051df247187240c188ecbe25cf269d50730215d1","st":[57,920,3],"unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/name"]},
"group#3620c03f64742fc13e32ea8775a1ad8d78450d90373c69a45ec0dae6fbac8c3d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3620c03f64742fc13e32ea8775a1ad8d78450d90373c69a45ec0dae6fbac8c3d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args"]},
"group#f79196b3d0b4787c60e719de7da6b38d9af6c8288bca18fbb24e675744cdcd69":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f79196b3d0b4787c60e719de7da6b38d9af6c8288bca18fbb24e675744cdcd69","st":[57,940,3],"unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args/properties/name"]},
"group#13d438af474deca7d973fbd26f909d299d2285f57a01838a3cbdd674cbf157cc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"13d438af474deca7d973fbd26f909d299d2285f57a01838a3cbdd674cbf157cc","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns"]},
"group#23dc5f5eeb14da8e55bde0bb7818502b8dad875f69fe2fd5e3651846eee87f9c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"23dc5f5eeb14da8e55bde0bb7818502b8dad875f69fe2fd5e3651846eee87f9c","st":[64,830,3],"unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns/properties/disposition"]},
"group#8203e7acda89cb152b22475cff79ef1331a2a18b3702a04d18332bd4d03a18e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8203e7acda89cb152b22475cff79ef1331a2a18b3702a04d18332bd4d03a18e0","st":[57,900,3],"unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns/properties/interface"]},
"group#445077e9a12cb409071f0d5d76e9694aa2fa7b3a9a4b07181d88930b257480d4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"445077e9a12cb409071f0d5d76e9694aa2fa7b3a9a4b07181d88930b257480d4","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args"]},
"group#0901c81e551a2c53c477350f69e20e41619157db9d3b7d9fddf4a95ad874f92f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0901c81e551a2c53c477350f69e20e41619157db9d3b7d9fddf4a95ad874f92f","st":[19,780,3],"unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/link_type"]},
"group#571bfdbe62f2244ce85cb32cc141eddc1aea5f192ed0dfa666cab812ec27e250":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"571bfdbe62f2244ce85cb32cc141eddc1aea5f192ed0dfa666cab812ec27e250","st":[57,890,3],"unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/name"]},
"group#632a18f44092d2e830044ebc9bef955a6ec24e6bf261a8a5d3e58f8953c1d6f5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"632a18f44092d2e830044ebc9bef955a6ec24e6bf261a8a5d3e58f8953c1d6f5","st":[57,880,3],"unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/peer_name"]},
"group#176291b130834675ebf058873992d9d4e2b2f460aec895b46e18753518f6145d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"176291b130834675ebf058873992d9d4e2b2f460aec895b46e18753518f6145d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns"]},
"group#14e92343245ee51dded321f1347b89bb3a5b3e42c6316f539dc9023d61860588":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14e92343245ee51dded321f1347b89bb3a5b3e42c6316f539dc9023d61860588","st":[64,760,3],"unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns/properties/disposition"]},
"group#7757bf8b59b9d6b614ed7c04ec51fbf230c174772d89261cbd8d10cad76447a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7757bf8b59b9d6b614ed7c04ec51fbf230c174772d89261cbd8d10cad76447a4","st":[57,830,3],"unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns/properties/interface"]},
"group#709bbb1aeb24a10570194893b83d4728aecdb26e20a209e9309308d48b10ce05":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"709bbb1aeb24a10570194893b83d4728aecdb26e20a209e9309308d48b10ce05","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args"]},
"group#1dc65ec328363d90ea02881aef08aea9220ea91080a47739e1f33f71a843ac89":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10956","chunk_sha256":"038afd7bb92e280934d1ff46d5a5a393a84c9388ceb2be448912da923d268abd","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1dc65ec328363d90ea02881aef08aea9220ea91080a47739e1f33f71a843ac89","st":[39,920,3],"unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/destination"]},
"group#b9bda96f96927def7238830f4da5390d8ba2f058de4cd7d9e05be294d181db9e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9bda96f96927def7238830f4da5390d8ba2f058de4cd7d9e05be294d181db9e","st":[31,960,3],"unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/gateway"]},
"group#1bf5f7e7c2333f3132377bdd3a1528e6c62b346c2ead32039e5697277d2af26d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1bf5f7e7c2333f3132377bdd3a1528e6c62b346c2ead32039e5697277d2af26d","st":[57,840,3],"unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/interface"]},
"group#e74dffc8c5ec95e97447231821b03ead81d9486873fa7115e96e15adba52a9e2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e74dffc8c5ec95e97447231821b03ead81d9486873fa7115e96e15adba52a9e2","st":[30,860,3],"unstructured":"no","targets":["method_input:add_route#/methods/add_route/args/properties/table"]},
"group#936ad18933a578c20ea112920e4fe57eee24c947987b2d5c76b8624e60b6e995":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"936ad18933a578c20ea112920e4fe57eee24c947987b2d5c76b8624e60b6e995","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns"]},
"group#1a40b1eedf85e77fde4ff4a99b980a979e460f6d3d15ad859f60849253cb0b85":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1a40b1eedf85e77fde4ff4a99b980a979e460f6d3d15ad859f60849253cb0b85","st":[64,840,3],"unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns/properties/disposition"]},
"group#756150f0234da8d540a977104ebe1876944917c7a8f6c5e9a188bbe1a861d9b3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"756150f0234da8d540a977104ebe1876944917c7a8f6c5e9a188bbe1a861d9b3","st":[57,810,3],"unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns/properties/interface"]},
"group#889af176e6747c114ac0d34f4661f79ed6dab460b51b4c45225745f063734b67":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"889af176e6747c114ac0d34f4661f79ed6dab460b51b4c45225745f063734b67","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_rule#/methods/add_rule/args"]},
"group#2aaa27c232fd2bf7fcd3eaf345dd6128f52b5808ee59b4b21fc61502469b137c":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10956","chunk_sha256":"038afd7bb92e280934d1ff46d5a5a393a84c9388ceb2be448912da923d268abd","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2aaa27c232fd2bf7fcd3eaf345dd6128f52b5808ee59b4b21fc61502469b137c","st":[39,520,3],"unstructured":"yes","targets":["method_input:add_rule#/methods/add_rule/args/properties/destination"]},
"group#dd94a5201b01f5479e3eb8d9e3ac05879d3271ebf70ef10d2ec29ca613f87d40":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd94a5201b01f5479e3eb8d9e3ac05879d3271ebf70ef10d2ec29ca613f87d40","st":[30,880,3],"unstructured":"no","targets":["method_input:add_rule#/methods/add_rule/args/properties/priority"]},
"group#bc17802804d9a128df9d51e89eaf9f83b61110624069f0f3301ff8d555e45e80":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc17802804d9a128df9d51e89eaf9f83b61110624069f0f3301ff8d555e45e80","st":[30,870,3],"unstructured":"no","targets":["method_input:add_rule#/methods/add_rule/args/properties/table"]},
"group#fc8e4d83f18e2c2852785468428657205fb8a9e84623e83e7c1b03aeae24350a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fc8e4d83f18e2c2852785468428657205fb8a9e84623e83e7c1b03aeae24350a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns"]},
"group#bb1949cf96da69812825232812ee194c1e7f65b0bb31d48bf5f04f94b4b9ad4d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"bb1949cf96da69812825232812ee194c1e7f65b0bb31d48bf5f04f94b4b9ad4d","st":[64,880,3],"unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns/properties/disposition"]},
"group#5a015b1b2298a2bc92437398e3e496ef97e2c021562942195216a413cf325792":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a015b1b2298a2bc92437398e3e496ef97e2c021562942195216a413cf325792","st":[57,810,3],"unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns/properties/interface"]},
"group#4f26244e2803e79acda0bd9fc2afbeec3150ec91688ff424d78368fd0f5a511b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f26244e2803e79acda0bd9fc2afbeec3150ec91688ff424d78368fd0f5a511b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args"]},
"group#05a6b014e74f6d86998afef41fbe224e3d0fea0777c3dcd9004a142e8ffc458f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05a6b014e74f6d86998afef41fbe224e3d0fea0777c3dcd9004a142e8ffc458f","st":[58,1000,2],"unstructured":"no","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/additionalProperties"]},
"group#c7d18a14209f6c255600cb98b3b0ec4dd280ad0d3da015300d407f9bed18c6cb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7d18a14209f6c255600cb98b3b0ec4dd280ad0d3da015300d407f9bed18c6cb","st":[39,520,3],"unstructured":"yes","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/properties/address"]},
"group#9d6eb20b3a6d1fb06ceba76edab95f77485706c71d9f4265d65c99bfb87398d2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d6eb20b3a6d1fb06ceba76edab95f77485706c71d9f4265d65c99bfb87398d2","st":[57,830,3],"unstructured":"yes","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/properties/name"]},
"group#9215ce13209fd636f668ffd51f0ae2fa33e4d397e86d22963658c4dc9a7d713f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9215ce13209fd636f668ffd51f0ae2fa33e4d397e86d22963658c4dc9a7d713f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns"]},
"group#b1a20217f792feb3827423904fa65bbfdf2cee53b44ce556da567faae37f3f41":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b1a20217f792feb3827423904fa65bbfdf2cee53b44ce556da567faae37f3f41","st":[64,670,3],"unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/$defs/DelIpv4AddressDisposition"]},
"group#a1a299b52ef8828191d70f51d264a4136509509123c7bd21178f498338298bb3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a1a299b52ef8828191d70f51d264a4136509509123c7bd21178f498338298bb3","st":[31,710,3],"unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/address"]},
"group#8bdb75a34fa5a9c02ef94d038de9f607e2614b3ccc6b165c7c436dfb06523d3a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8bdb75a34fa5a9c02ef94d038de9f607e2614b3ccc6b165c7c436dfb06523d3a","st":[59,560,3],"unstructured":"unresolved","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/disposition"]},
"group#dbf69a7b8963848e7ec8cc9ef7138345c424c7aa91ec19223267530f4b1bf694":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbf69a7b8963848e7ec8cc9ef7138345c424c7aa91ec19223267530f4b1bf694","st":[57,790,3],"unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/interface"]},
"group#82d4facf74b8c967bdbb1aa2b3e1d7cc55303be41c65228a8a5cbecfefe1192c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"82d4facf74b8c967bdbb1aa2b3e1d7cc55303be41c65228a8a5cbecfefe1192c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:del_link#/methods/del_link/args"]},
"group#064a8b5e026126d2ee7f20efc0b84551055151237908fd1b25ab6f0f4d0bc6ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"064a8b5e026126d2ee7f20efc0b84551055151237908fd1b25ab6f0f4d0bc6ad","st":[57,820,3],"unstructured":"yes","targets":["method_input:del_link#/methods/del_link/args/properties/name"]},
"group#bc3757e658bade6f757b482b530dd7c400e2288406611d01829909fcf17f6e14":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc3757e658bade6f757b482b530dd7c400e2288406611d01829909fcf17f6e14","st":[65,1000,2],"unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns"]},
"group#f11cdc5976c448bf518f5f82b474e3be72dc0e3fa0cd854464ffdc3b61ea94a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f11cdc5976c448bf518f5f82b474e3be72dc0e3fa0cd854464ffdc3b61ea94a4","st":[64,870,3],"unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns/properties/disposition"]},
"group#15746e6c4c33821a7c83ec4cf6852677782b0909cc590facce3301f72404e265":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15746e6c4c33821a7c83ec4cf6852677782b0909cc590facce3301f72404e265","st":[57,830,3],"unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns/properties/interface"]},
"group#e87ef9892ddd007a1f27f3cb6fcd55299cef8d0e56f1596bb1a94a0dc02a3290":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e87ef9892ddd007a1f27f3cb6fcd55299cef8d0e56f1596bb1a94a0dc02a3290","st":[65,1000,2],"unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args"]},
"group#7eaa009f305ea3a822e8d8e646c68a023550790ed0a0356c1c4fd99e6dcfed9a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7eaa009f305ea3a822e8d8e646c68a023550790ed0a0356c1c4fd99e6dcfed9a","st":[39,920,3],"unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/destination"]},
"group#8efa844d427fa33e1b1ef8fc0843d19fea7d13d31b75a93da4e34c51ecc94013":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[20,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8efa844d427fa33e1b1ef8fc0843d19fea7d13d31b75a93da4e34c51ecc94013","st":[31,930,3],"unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/gateway"]},
"group#a47fcb96a21952e9542f68f4ac34b4f5500925d51ba9cd485edf9670a8c185ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a47fcb96a21952e9542f68f4ac34b4f5500925d51ba9cd485edf9670a8c185ef","st":[57,810,3],"unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/interface"]},
"group#695b6f46ca7274051a2e0cc3b19ad929df33a708c2425d395f73197d80466a51":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"695b6f46ca7274051a2e0cc3b19ad929df33a708c2425d395f73197d80466a51","st":[30,820,3],"unstructured":"no","targets":["method_input:del_route#/methods/del_route/args/properties/table"]},
"group#57f2880f1abf04528219574e9e3e50905405944912c6602adb51d7032747c0e9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"57f2880f1abf04528219574e9e3e50905405944912c6602adb51d7032747c0e9","st":[65,1000,2],"unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns"]},
"group#2fcd0d85ab18ec1da3ae94edd58ffbf575d973b7fcaf851a953c28f31d060dd1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2fcd0d85ab18ec1da3ae94edd58ffbf575d973b7fcaf851a953c28f31d060dd1","st":[64,920,3],"unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns/properties/disposition"]},
"group#64773175856cda88427810c89cfd536c5764e4e0980f7ff95d5fcbfdc6696636":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[50,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64773175856cda88427810c89cfd536c5764e4e0980f7ff95d5fcbfdc6696636","st":[57,680,3],"unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns/properties/interface"]},
"group#56471da95574b226fd3707e9dc262886182166086bf22ee145c6a07708be142c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56471da95574b226fd3707e9dc262886182166086bf22ee145c6a07708be142c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args"]},
"group#fd235eeb1a1ce39c392f6f5ace99cb3def42c6cdd42d700bd40681e2e887e6da":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fd235eeb1a1ce39c392f6f5ace99cb3def42c6cdd42d700bd40681e2e887e6da","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns"]},
"group#458c985bf01823e984e4771983f0de94f0c8529d93b4d7f769c812f38e5e847f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"458c985bf01823e984e4771983f0de94f0c8529d93b4d7f769c812f38e5e847f","st":[64,910,3],"unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns/properties/disposition"]},
"group#ca5ec75edf165407bb97ef3dfdefc1207df381c2d104291c979ee8c6214a859b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca5ec75edf165407bb97ef3dfdefc1207df381c2d104291c979ee8c6214a859b","st":[57,650,3],"unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns/properties/interface"]},
"group#248d3bed8c1d6e825aad9145f7de2d2443947b7c7e149b65b5fde6d3916a5b5d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"248d3bed8c1d6e825aad9145f7de2d2443947b7c7e149b65b5fde6d3916a5b5d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_state#/methods/set_link_state/args"]},
"group#a54dffe2f5dcbd83ed3c45e573587fab01dd64fc68d2d003e1e8b419e3662cb4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a54dffe2f5dcbd83ed3c45e573587fab01dd64fc68d2d003e1e8b419e3662cb4","st":[57,800,3],"unstructured":"yes","targets":["method_input:set_link_state#/methods/set_link_state/args/properties/name"]},
"group#b52708b21c5d60b025c22cf78ee833d52a6ae251f0e16f90fa562b83ff3d58a8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b52708b21c5d60b025c22cf78ee833d52a6ae251f0e16f90fa562b83ff3d58a8","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns"]},
"group#f237362ef2b10d7684bf104e023ca707d9e098826e7a8532bf38da5e454b21e4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f237362ef2b10d7684bf104e023ca707d9e098826e7a8532bf38da5e454b21e4","st":[64,900,3],"unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns/properties/disposition"]},
"group#9449991646b280413582c3f4eae7e5003741cbc257667e88c32f86955f616868":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9449991646b280413582c3f4eae7e5003741cbc257667e88c32f86955f616868","st":[57,660,3],"unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns/properties/interface"]},
"group#95e82b67013dddd87f30f3b61fa981a62a8ddfb644d990a3aaa492ec68d4d32a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95e82b67013dddd87f30f3b61fa981a62a8ddfb644d990a3aaa492ec68d4d32a","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args"]},
"group#50b6042e3c243982bde72f4e328569d360c71bfb4158311b0d21db7901521f3b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50b6042e3c243982bde72f4e328569d360c71bfb4158311b0d21db7901521f3b","st":[57,660,3],"unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args/properties/name"]},
"group#58caa8355d43ab91f28b21ccf697879b434ffac21b195758ca299f4023f61646":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"58caa8355d43ab91f28b21ccf697879b434ffac21b195758ca299f4023f61646","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns"]},
"group#5d93e302592fc78d5c5770f288df4de064ce75f335994270c8eddc270f219f70":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d93e302592fc78d5c5770f288df4de064ce75f335994270c8eddc270f219f70","st":[64,740,3],"unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns/properties/disposition"]},
"group#491324af922bb07c092db727c893b55ba63187f98e3f8f451dfa7a286a92f04a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"491324af922bb07c092db727c893b55ba63187f98e3f8f451dfa7a286a92f04a","st":[57,590,3],"unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns/properties/interface"]}
}"####,
    }
}
// End source-owned Jev field context.
