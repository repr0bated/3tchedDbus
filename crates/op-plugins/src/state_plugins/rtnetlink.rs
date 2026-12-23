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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a1eb01b9bbc7ac5e4f3435cb8560cb767305eb972df38bda483e8f30041454cf","unstructured":"unresolved"} */ /// Desired state: "up" or "down"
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"357f5577da42e307497570370ea3ac5047beefb902ad7b6529912579fe41abf4","unstructured":"yes"} */ /// MAC address
    pub mac: String,
}

/// set_default_route method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SetDefaultRouteInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea1436df6759b8f4140a6a00d2773797d5727ea368b45c339cb86db8037d7c19","unstructured":"yes"} */ /// Interface name for default route
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7dcbfeb73959c364217d7d813dd0773adc34a3c50d57e0041b727ad9dd73fb3f","unstructured":"yes"} */ /// Gateway IP address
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
"group#a1eb01b9bbc7ac5e4f3435cb8560cb767305eb972df38bda483e8f30041454cf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a1eb01b9bbc7ac5e4f3435cb8560cb767305eb972df38bda483e8f30041454cf","unstructured":"unresolved","targets":["method_input:set_link_state#/methods/set_link_state/args/properties/state"]},
"group#0900633fe409d2ac4c55d8e52197735bc8dd61ff705c1b5a3a7a2d35b1583222":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10957","chunk_sha256":"55d063f4e5fe708eab4654d5a81dea39854585f10c8f8e1c38ecfa2c72cf566e","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0900633fe409d2ac4c55d8e52197735bc8dd61ff705c1b5a3a7a2d35b1583222","unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args/properties/address"]},
"group#357f5577da42e307497570370ea3ac5047beefb902ad7b6529912579fe41abf4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"357f5577da42e307497570370ea3ac5047beefb902ad7b6529912579fe41abf4","unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args/properties/mac"]},
"group#ea1436df6759b8f4140a6a00d2773797d5727ea368b45c339cb86db8037d7c19":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea1436df6759b8f4140a6a00d2773797d5727ea368b45c339cb86db8037d7c19","unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args/properties/name"]},
"group#7dcbfeb73959c364217d7d813dd0773adc34a3c50d57e0041b727ad9dd73fb3f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7dcbfeb73959c364217d7d813dd0773adc34a3c50d57e0041b727ad9dd73fb3f","unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args/properties/gateway"]},
"group#6c0df2ea28bf01a22278a7c5b30c94e0c5f119861a2c77e56c3254de1040d05e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c0df2ea28bf01a22278a7c5b30c94e0c5f119861a2c77e56c3254de1040d05e","unstructured":"no","targets":["state#/fields/interfaces/field_type/array/object/state"]},
"group#ba45c26c06af82eff3f58e7123f114773ad95d82c471b7135d9c65fa9dd39e06":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4650","chunk_sha256":"64c1faef7a1141969d1ac3460b5b883f0c90a29726c3efd7e5f36db75ae7f003","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"ba45c26c06af82eff3f58e7123f114773ad95d82c471b7135d9c65fa9dd39e06","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/addresses"]},
"group#c6a731caec397a3ce14e3fac570cc37810f470e94ce60b2b214d2939e0c7fff3":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"c6a731caec397a3ce14e3fac570cc37810f470e94ce60b2b214d2939e0c7fff3","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/mac_address"]},
"group#5696602c13c8b9d4bc33255f0b724d517d758ed7765c0c2a60e85e86060f5e77":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5696602c13c8b9d4bc33255f0b724d517d758ed7765c0c2a60e85e86060f5e77","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/default_gateway"]},
"group#9ecfec4b3ffe43bd1bd7875e2350f6838d565c10cfc8c0fad4cf4075b3ff4577":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5025","chunk_sha256":"060ac8f02664ff19abb3178663e37afa6cd78a2dd5d276064a02c5ed7b316471","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9ecfec4b3ffe43bd1bd7875e2350f6838d565c10cfc8c0fad4cf4075b3ff4577","unstructured":"yes","targets":["state#/fields/interfaces"]},
"group#8222e09150687c598590a42ba5f17730ed67d434b8354667afb70d85f87596bf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8222e09150687c598590a42ba5f17730ed67d434b8354667afb70d85f87596bf","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array"]},
"group#50dfa41f5eb8609f5bb9cbab3978642d185eb151680d8524ed9465ca2ed52fad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50dfa41f5eb8609f5bb9cbab3978642d185eb151680d8524ed9465ca2ed52fad","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/addresses/field_type/array"]},
"group#9f607277dcb6d09c47183e7c83e5c6a9d33a4631a9200a7d74b9c55d32ca8b6e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f607277dcb6d09c47183e7c83e5c6a9d33a4631a9200a7d74b9c55d32ca8b6e","unstructured":"yes","targets":["state#/fields/interfaces/field_type/array/object/name"]},
"group#341166f8cf2ba5ec0dd4ab31f83499091400e5b526ab19fb4b0365b2e405e8c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"341166f8cf2ba5ec0dd4ab31f83499091400e5b526ab19fb4b0365b2e405e8c0","unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args"]},
"group#ff3518df7d5d5d59bacbd8d53a9ead74c5443a15a49420cb5c87ed6ef513f486":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff3518df7d5d5d59bacbd8d53a9ead74c5443a15a49420cb5c87ed6ef513f486","unstructured":"yes","targets":["method_input:add_ipv4_address#/methods/add_ipv4_address/args/properties/name"]},
"group#e854eae76d185815734f7e49bc69d8bc78811ba05f66ebee2c928d3ee0dac373":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e854eae76d185815734f7e49bc69d8bc78811ba05f66ebee2c928d3ee0dac373","unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns"]},
"group#4bd4eba3ff9159d39f623067e2e9771758247868b89cc348eaba4951b93899ff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4bd4eba3ff9159d39f623067e2e9771758247868b89cc348eaba4951b93899ff","unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns/properties/disposition"]},
"group#a2a99d92c3dc2be4cea21707d24fe20e041a65512d2287ba15b603a8c94306a0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2a99d92c3dc2be4cea21707d24fe20e041a65512d2287ba15b603a8c94306a0","unstructured":"yes","targets":["method_result:add_ipv4_address#/methods/add_ipv4_address/returns/properties/interface"]},
"group#391aafab7f463bcc872af57e6d0b59b817c8aa21ab325d26403dc6badcfd9cde":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"391aafab7f463bcc872af57e6d0b59b817c8aa21ab325d26403dc6badcfd9cde","unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args"]},
"group#bc16b24bc01aa0a0f63c451cf6bfc3257ff419483e22020ea342ff35135eda50":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc16b24bc01aa0a0f63c451cf6bfc3257ff419483e22020ea342ff35135eda50","unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/link_type"]},
"group#66008f0fb688576b820b9df1ba45d2ca3d5c5885ce9c98159fab14305205232c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"66008f0fb688576b820b9df1ba45d2ca3d5c5885ce9c98159fab14305205232c","unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/name"]},
"group#3da261896863ff30e912463970fc46f5de2881396babcba1b20157e03b195742":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3da261896863ff30e912463970fc46f5de2881396babcba1b20157e03b195742","unstructured":"yes","targets":["method_input:add_link#/methods/add_link/args/properties/peer_name"]},
"group#6a82069459f26246ccdeae43b58b1e7fada97c039b6a72c276dbea2112b5d507":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6a82069459f26246ccdeae43b58b1e7fada97c039b6a72c276dbea2112b5d507","unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns"]},
"group#ea4c0830451936c211b50b80b83f6355463882d2d6bc5f3dae5644e8b508db32":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea4c0830451936c211b50b80b83f6355463882d2d6bc5f3dae5644e8b508db32","unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns/properties/disposition"]},
"group#642bf86737ee363e58d88066e348efa731f2e8aac40caf6d144d61890e280c9c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"642bf86737ee363e58d88066e348efa731f2e8aac40caf6d144d61890e280c9c","unstructured":"yes","targets":["method_result:add_link#/methods/add_link/returns/properties/interface"]},
"group#731303bbd303e279d295a1f275b0fb8efda3d0294e8dd5f2ad47ff05fee67c9c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"731303bbd303e279d295a1f275b0fb8efda3d0294e8dd5f2ad47ff05fee67c9c","unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args"]},
"group#d215fadd590aacec098903648eaa7e2d841ef827495b6ffc95f87d507847bb70":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10956","chunk_sha256":"038afd7bb92e280934d1ff46d5a5a393a84c9388ceb2be448912da923d268abd","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d215fadd590aacec098903648eaa7e2d841ef827495b6ffc95f87d507847bb70","unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/destination"]},
"group#2027dfb644fab88173a6303b8707952d481b7f9fe26edfdb86c6c8b73a47da2c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2027dfb644fab88173a6303b8707952d481b7f9fe26edfdb86c6c8b73a47da2c","unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/gateway"]},
"group#ccf076e0920c535412cf18d2e6ecfc921766f63405a7783105622b2c4ca14d98":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccf076e0920c535412cf18d2e6ecfc921766f63405a7783105622b2c4ca14d98","unstructured":"yes","targets":["method_input:add_route#/methods/add_route/args/properties/interface"]},
"group#3c650b52d527477583476e3e3093414e639b9b9de5399ceb138eb3a83fdba19e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3c650b52d527477583476e3e3093414e639b9b9de5399ceb138eb3a83fdba19e","unstructured":"no","targets":["method_input:add_route#/methods/add_route/args/properties/table"]},
"group#c63d715f9433a6e6e0f6200e745d1133c7231d9357fda989aefe271e021468d9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c63d715f9433a6e6e0f6200e745d1133c7231d9357fda989aefe271e021468d9","unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns"]},
"group#aae7742e2802c22c2bdc79973b9cf744264ee50ec93f5e9599ef7033a290d5db":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"aae7742e2802c22c2bdc79973b9cf744264ee50ec93f5e9599ef7033a290d5db","unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns/properties/disposition"]},
"group#9bd6822c1a87f6beffe2984cb955bf7a367a1f78ddd6f6b92c1a9ca42670ff1e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bd6822c1a87f6beffe2984cb955bf7a367a1f78ddd6f6b92c1a9ca42670ff1e","unstructured":"yes","targets":["method_result:add_route#/methods/add_route/returns/properties/interface"]},
"group#35d52a7cc26f3a6afd04001a57d998043954a4d97719888fa1dbd086d0ecd060":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"35d52a7cc26f3a6afd04001a57d998043954a4d97719888fa1dbd086d0ecd060","unstructured":"yes","targets":["method_input:add_rule#/methods/add_rule/args"]},
"group#411026c51498ecbb8d13bc6c5139e4c9b5ea87d19a0e2a4773ad8edf2fea932e":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_10956","chunk_sha256":"038afd7bb92e280934d1ff46d5a5a393a84c9388ceb2be448912da923d268abd","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"411026c51498ecbb8d13bc6c5139e4c9b5ea87d19a0e2a4773ad8edf2fea932e","unstructured":"yes","targets":["method_input:add_rule#/methods/add_rule/args/properties/destination"]},
"group#4159b0a8c875e2d4cf5bdd25410b4f6acaeea9ef6f985db4ec93ad8689b39ee5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4159b0a8c875e2d4cf5bdd25410b4f6acaeea9ef6f985db4ec93ad8689b39ee5","unstructured":"no","targets":["method_input:add_rule#/methods/add_rule/args/properties/priority"]},
"group#621ac4c7001250b42e1ca3d32a3c4643f0926f3a45eedd15e10b2f6caaeb34a1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"621ac4c7001250b42e1ca3d32a3c4643f0926f3a45eedd15e10b2f6caaeb34a1","unstructured":"no","targets":["method_input:add_rule#/methods/add_rule/args/properties/table"]},
"group#91b3f10db9190a0d309ab155c2c764ea08d918b42927ce54d629b6e26640758f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"91b3f10db9190a0d309ab155c2c764ea08d918b42927ce54d629b6e26640758f","unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns"]},
"group#a49c92a67b98700a0ef6cf60737a792c9c1eecb77d4505d02db63f4600a38130":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a49c92a67b98700a0ef6cf60737a792c9c1eecb77d4505d02db63f4600a38130","unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns/properties/disposition"]},
"group#983ffb83b14cba763c6e86d4b94fbcac3e67d89e717da3614a9d9ef1e405e7a5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"983ffb83b14cba763c6e86d4b94fbcac3e67d89e717da3614a9d9ef1e405e7a5","unstructured":"yes","targets":["method_result:add_rule#/methods/add_rule/returns/properties/interface"]},
"group#49f87a3dcc20a3c55cc7159c5421ac525ba24e12eee7791ac4782c7500972324":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49f87a3dcc20a3c55cc7159c5421ac525ba24e12eee7791ac4782c7500972324","unstructured":"unresolved","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args"]},
"group#6a10fbdca2160768ecc55a2fa972cae0cad6cd554e981baeb5f836d51fde82df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a10fbdca2160768ecc55a2fa972cae0cad6cd554e981baeb5f836d51fde82df","unstructured":"no","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/additionalProperties"]},
"group#60a0498231b596a44741568ce9aaf402efbcfe90aa1482df5304ef29e0153d6c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60a0498231b596a44741568ce9aaf402efbcfe90aa1482df5304ef29e0153d6c","unstructured":"yes","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/properties/address"]},
"group#37cd947c3c4c5d72d2aae662910d53f788c07944285bd98c2528cc67eb4071e9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37cd947c3c4c5d72d2aae662910d53f788c07944285bd98c2528cc67eb4071e9","unstructured":"yes","targets":["method_input:del_ipv4_address#/methods/del_ipv4_address/args/properties/name"]},
"group#c8cdb8a30cb19e659234803f4e91ce5200622a5a8c37f72e0da9a8ba192e1f3e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8cdb8a30cb19e659234803f4e91ce5200622a5a8c37f72e0da9a8ba192e1f3e","unstructured":"unresolved","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns"]},
"group#8819b9b13cecc6ca188da0356be2be824314a897b8a935b45708840c41bd2e3f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8819b9b13cecc6ca188da0356be2be824314a897b8a935b45708840c41bd2e3f","unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/$defs/DelIpv4AddressDisposition"]},
"group#1e3cb5a812873566bd53892aa72058a5999fdaab09e275b6bb3d86340f7160c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e3cb5a812873566bd53892aa72058a5999fdaab09e275b6bb3d86340f7160c0","unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/address"]},
"group#3829145675a0e684e43aa9f82a9d8225c87ac45edb14f375931a5b4496389b35":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3829145675a0e684e43aa9f82a9d8225c87ac45edb14f375931a5b4496389b35","unstructured":"unresolved","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/disposition"]},
"group#244021f80523dcae6487f24fae019734d2602c1d5529d8ce58fdffc330aced36":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"244021f80523dcae6487f24fae019734d2602c1d5529d8ce58fdffc330aced36","unstructured":"yes","targets":["method_result:del_ipv4_address#/methods/del_ipv4_address/returns/properties/interface"]},
"group#14833a0e73b9e5c58e95184d960a425f3a2ab4365bf414d2aa00b9bcb87821c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14833a0e73b9e5c58e95184d960a425f3a2ab4365bf414d2aa00b9bcb87821c6","unstructured":"yes","targets":["method_input:del_link#/methods/del_link/args"]},
"group#44ab3a2673f78c27b18f4adeef4704a26afc0f9f5308d30e937b2179142378c7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44ab3a2673f78c27b18f4adeef4704a26afc0f9f5308d30e937b2179142378c7","unstructured":"yes","targets":["method_input:del_link#/methods/del_link/args/properties/name"]},
"group#e89a761f6c3f61ab3bd1a5dc30af322a11d9646022ed64b907c3a0b5198b898d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e89a761f6c3f61ab3bd1a5dc30af322a11d9646022ed64b907c3a0b5198b898d","unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns"]},
"group#d56f96f1d499ed5693ca03d5d033d750ef6314b01ffa6bd43b9ce958b05dd739":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d56f96f1d499ed5693ca03d5d033d750ef6314b01ffa6bd43b9ce958b05dd739","unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns/properties/disposition"]},
"group#d9ddaf85e12a4887e05ecb616babf0de51291182c781948482325569fdcbc8d6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9ddaf85e12a4887e05ecb616babf0de51291182c781948482325569fdcbc8d6","unstructured":"yes","targets":["method_result:del_link#/methods/del_link/returns/properties/interface"]},
"group#91497cf36313d7f15c6b20ab9d89970d6a1bab819d7863501eafd870fca483b7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"91497cf36313d7f15c6b20ab9d89970d6a1bab819d7863501eafd870fca483b7","unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args"]},
"group#f0bae6bfe194ddda9fadf49faa353febbd67efcb8104d5d3aeb05f66bd35feb4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0bae6bfe194ddda9fadf49faa353febbd67efcb8104d5d3aeb05f66bd35feb4","unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/destination"]},
"group#72ffd2405c2e43a2f9e7aa5ca4195fbf52528d2457571a3fd99a77fe05b8f5df":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72ffd2405c2e43a2f9e7aa5ca4195fbf52528d2457571a3fd99a77fe05b8f5df","unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/gateway"]},
"group#4adf830440d28742aa302f8e08b7bbf17abfb11361a46d94ddf60e831105a24c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4adf830440d28742aa302f8e08b7bbf17abfb11361a46d94ddf60e831105a24c","unstructured":"yes","targets":["method_input:del_route#/methods/del_route/args/properties/interface"]},
"group#3319a9bfe46a65aa925f3966e3364bb64e1ecf084e4438274c7a7a10d5672860":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3319a9bfe46a65aa925f3966e3364bb64e1ecf084e4438274c7a7a10d5672860","unstructured":"no","targets":["method_input:del_route#/methods/del_route/args/properties/table"]},
"group#46ba4706c35bb31a9807bc7dd4a70a4a1e53768ec52b5740900795985da98f9d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"46ba4706c35bb31a9807bc7dd4a70a4a1e53768ec52b5740900795985da98f9d","unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns"]},
"group#c82e6ffc2ecc091316a8ba2668ebd3c5938bda808829f75596f216a4bf677da8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c82e6ffc2ecc091316a8ba2668ebd3c5938bda808829f75596f216a4bf677da8","unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns/properties/disposition"]},
"group#be90f7a2e8f46617647e10186524348369a8513ac79dbd5f600e26ced8ca791d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be90f7a2e8f46617647e10186524348369a8513ac79dbd5f600e26ced8ca791d","unstructured":"yes","targets":["method_result:del_route#/methods/del_route/returns/properties/interface"]},
"group#1fdf35bbb8929e63b9f0a5a76744b024f5d98608e0c0d650f8840614c6cf776b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fdf35bbb8929e63b9f0a5a76744b024f5d98608e0c0d650f8840614c6cf776b","unstructured":"yes","targets":["method_input:set_default_route#/methods/set_default_route/args"]},
"group#7bd79a164255dd468d6d16ec617ff87e34664e46974c32239cfc1d6852e266ca":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7bd79a164255dd468d6d16ec617ff87e34664e46974c32239cfc1d6852e266ca","unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns"]},
"group#21b87b8fe8b75c35a8be024aea7bc02161b4982829ab6d44bbf363d6f65d084d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"21b87b8fe8b75c35a8be024aea7bc02161b4982829ab6d44bbf363d6f65d084d","unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns/properties/disposition"]},
"group#5e79fe7f252e0cfd45713f2ac97e5a0f697f6f09e86884f360c76d7899559622":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e79fe7f252e0cfd45713f2ac97e5a0f697f6f09e86884f360c76d7899559622","unstructured":"yes","targets":["method_result:set_default_route#/methods/set_default_route/returns/properties/interface"]},
"group#3d35e53dc427e04ca1727ddcfb9b9a8bc5d0b236725800013b4e0e63a1d801b0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3d35e53dc427e04ca1727ddcfb9b9a8bc5d0b236725800013b4e0e63a1d801b0","unstructured":"yes","targets":["method_input:set_link_state#/methods/set_link_state/args"]},
"group#6d6d90447bf55d9f8db7792f1a11ff5f4dcc8c18ca2f0c3b04b4e6370174581e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d6d90447bf55d9f8db7792f1a11ff5f4dcc8c18ca2f0c3b04b4e6370174581e","unstructured":"yes","targets":["method_input:set_link_state#/methods/set_link_state/args/properties/name"]},
"group#e32fecde855a3050d369cf72b63b6dfa31476e195f498a5ec6a9553d9d630402":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e32fecde855a3050d369cf72b63b6dfa31476e195f498a5ec6a9553d9d630402","unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns"]},
"group#06112f5fc525b01661ace468fdc97614192fce5c698810186791e30b1d631caf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"06112f5fc525b01661ace468fdc97614192fce5c698810186791e30b1d631caf","unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns/properties/disposition"]},
"group#2a998618f659b7bdafa699cdaa208e0fb94ea9f35ec79746646a48f469a95e53":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a998618f659b7bdafa699cdaa208e0fb94ea9f35ec79746646a48f469a95e53","unstructured":"yes","targets":["method_result:set_link_state#/methods/set_link_state/returns/properties/interface"]},
"group#7daf9f1dc008ae31afd8aa3259259923a2cd06ac1bb07b286ffafc032a3130fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7daf9f1dc008ae31afd8aa3259259923a2cd06ac1bb07b286ffafc032a3130fa","unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args"]},
"group#19ab0fbe3abd740df82c20ddb9486b9f5660f54c5d63b58f3ee13529556f2893":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19ab0fbe3abd740df82c20ddb9486b9f5660f54c5d63b58f3ee13529556f2893","unstructured":"yes","targets":["method_input:set_mac_address#/methods/set_mac_address/args/properties/name"]},
"group#114050ba2a736c76759b0c39c3412dfe7563366ccce9cf45d27fb83ece807f95":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"114050ba2a736c76759b0c39c3412dfe7563366ccce9cf45d27fb83ece807f95","unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns"]},
"group#ee6cb64016b151ebd15c9344363ee2896b90e5de559f8f41c23b72e45c6f7602":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee6cb64016b151ebd15c9344363ee2896b90e5de559f8f41c23b72e45c6f7602","unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns/properties/disposition"]},
"group#99c345a6ca3833562efab278125090025c7d370ad7be456a393e9de0f7716c6f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99c345a6ca3833562efab278125090025c7d370ad7be456a393e9de0f7716c6f","unstructured":"yes","targets":["method_result:set_mac_address#/methods/set_mac_address/returns/properties/interface"]}
}"####,
    }
}
// End source-owned Jev field context.
