use schemars::JsonSchema;
// dnsresolver_plugin.rs
use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::{Constraint, FieldSchema, FieldType, PluginSchema};

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DnsState {
    /// DNS plugin state schema.
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.dnsresolver.schema@v1"))]
    pub version: u32,
    #[schemars(extend("x-oscal-subid" = "obs.software.dnsresolver.state.items@v1"))]
    pub items: Vec<DnsItem>,
}

#[derive(Debug, Copy, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[schemars(extend("x-oscal-subid" = "obs.software.dnsresolver.mode.enforce@v1"))]
    Enforce,
    #[schemars(extend("x-oscal-subid" = "obs.software.dnsresolver.mode.observe-only@v1"))]
    ObserveOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DnsItem {
    /// DNS item identifier.
    #[schemars(extend("x-oscal-subid" = "exp.software.dnsresolver.item.id@v1"))]
    pub id: String,
    /// DNS mode.
    #[schemars(extend("x-oscal-subid" = "obs.software.dnsresolver.item.mode@v1"))]
    pub mode: Mode,
    /// DNS server list.
    #[schemars(extend("x-oscal-subid" = "mut.software.dnsresolver.item.servers@v1"))]
    pub servers: Vec<String>,
    /// DNS search domains.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.software.dnsresolver.item.search@v1"))]
    pub search: Option<Vec<String>>,
    /// DNS options.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.software.dnsresolver.item.options@v1"))]
    pub options: Option<Vec<String>>,
}

pub struct DnsResolverPlugin;

impl Default for DnsResolverPlugin {
    fn default() -> Self {
        Self
    }
}

impl DnsResolverPlugin {
    pub fn new() -> Self {
        Self
    }

    fn normalize(v: &[String]) -> Vec<String> {
        let mut out = v.to_vec();
        out.sort();
        out.dedup();
        out
    }

    fn equal_desired(cur: &DnsItem, want: &DnsItem) -> bool {
        Self::normalize(&cur.servers) == Self::normalize(&want.servers)
            && cur.search.as_ref().map(|v| Self::normalize(v))
                == want.search.as_ref().map(|v| Self::normalize(v))
            && cur.options.as_ref().map(|v| Self::normalize(v))
                == want.options.as_ref().map(|v| Self::normalize(v))
    }
}

#[async_trait]
impl StatePlugin for DnsResolverPlugin {
    fn name(&self) -> &str {
        "dnsresolver"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(dnsresolver_schema().subsidiary(|capability| matches!(capability, "dnsresolver.read")))
    }

    async fn calculate_diff(&self, _current: &Value, desired: &Value) -> Result<StateDiff> {
        let want: DnsState = match simd_json::serde::from_owned_value(desired.clone()) {
            Ok(v) => v,
            Err(_) => DnsState {
                version: 1,
                items: Vec::new(),
            },
        };
        let cur_all = query_manager_state().await?;
        let cur = cur_all.first();
        let mut actions = Vec::new();
        for item in &want.items {
            match cur {
                Some(c) if Self::equal_desired(c, item) => actions.push(StateAction::NoOp {
                    resource: item.id.clone(),
                }),
                Some(_) => actions.push(StateAction::Modify {
                    resource: item.id.clone(),
                    changes: simd_json::serde::to_owned_value(item).unwrap_or(simd_json::json!({})),
                }),
                None => actions.push(StateAction::Create {
                    resource: item.id.clone(),
                    config: simd_json::serde::to_owned_value(item).unwrap_or(simd_json::json!({})),
                }),
            }
        }
        let meta = DiffMetadata {
            timestamp: chrono::Utc::now().timestamp(),
            current_hash: format!(
                "{:x}",
                md5::compute(
                    simd_json::to_string(&simd_json::json!({"items": cur_all})).unwrap_or_default()
                )
            ),
            desired_hash: format!(
                "{:x}",
                md5::compute(simd_json::to_string(&want).unwrap_or_default())
            ),
        };
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: meta,
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let mut changes_applied = Vec::new();
        let mut errors = Vec::new();
        for action in &diff.actions {
            match action {
                StateAction::Create { resource, config }
                | StateAction::Modify {
                    resource,
                    changes: config,
                } => {
                    let item: DnsItem = match simd_json::serde::from_owned_value(config.clone()) {
                        Ok(v) => v,
                        Err(_) => {
                            errors.push(format!("{}: invalid payload", resource));
                            continue;
                        }
                    };
                    match item.mode {
                        Mode::ObserveOnly => {
                            changes_applied.push(format!("{}: no action required", resource))
                        }
                        Mode::Enforce => errors.push(format!(
                            "{}: use set_link_dns or set_link_dns_ex; global resolv.conf writes are unsupported",
                            resource
                        )),
                    }
                }
                StateAction::Delete { resource } => {
                    changes_applied.push(format!("{}: delete not supported", resource));
                }
                StateAction::NoOp { resource } => {
                    changes_applied.push(format!("{}: no action required", resource));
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

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let want: DnsState = match simd_json::serde::from_owned_value(desired.clone()) {
            Ok(v) => v,
            Err(_) => return Ok(true),
        };
        let cur_all = query_manager_state().await?;
        let cur = match cur_all.first() {
            Some(v) => v,
            None => return Ok(false),
        };
        for item in &want.items {
            if !Self::equal_desired(cur, item) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: format!("{}-{}", self.name(), chrono::Utc::now().timestamp()),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::json!({}),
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

const RESOLVE1_DESTINATION: &str = "org.freedesktop.resolve1";
const RESOLVE1_PATH: &str = "/org/freedesktop/resolve1";
const RESOLVE1_MANAGER: &str = "org.freedesktop.resolve1.Manager";

async fn resolve1_manager<'a>(connection: &'a zbus::Connection) -> Result<zbus::Proxy<'a>> {
    zbus::Proxy::new(
        connection,
        RESOLVE1_DESTINATION,
        RESOLVE1_PATH,
        RESOLVE1_MANAGER,
    )
    .await
    .context("create resolve1 Manager proxy")
}

async fn query_manager_state() -> Result<Vec<DnsItem>> {
    let connection = zbus::Connection::system()
        .await
        .context("connect to system D-Bus")?;
    let manager = resolve1_manager(&connection).await?;
    let dns: Vec<(i32, i32, Vec<u8>)> = manager
        .get_property("DNS")
        .await
        .context("read resolve1 DNS property")?;
    let servers: Vec<String> = dns
        .into_iter()
        .map(|(_, family, address)| match (family, address.as_slice()) {
            (2, [a, b, c, d]) => Ok(std::net::Ipv4Addr::new(*a, *b, *c, *d).to_string()),
            (10, bytes) if bytes.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                Ok(std::net::Ipv6Addr::from(octets).to_string())
            }
            _ => anyhow::bail!("resolve1 returned a malformed DNS address"),
        })
        .collect::<Result<_>>()?;
    let domains: Vec<(i32, String, bool)> = manager
        .get_property("Domains")
        .await
        .context("read resolve1 Domains property")?;
    Ok(vec![DnsItem {
        id: "manager".into(),
        mode: Mode::ObserveOnly,
        servers,
        search: Some(
            domains
                .into_iter()
                .filter_map(|(_, domain, route_only)| (!route_only).then_some(domain))
                .collect(),
        ),
        options: None,
    }])
}

/// Aggregate provider observation; callers preserve unrelated declared items.
pub async fn observe_dnsresolver_manager() -> Result<Vec<DnsItem>> {
    query_manager_state().await
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsAddress {
    pub ifindex: i32,
    pub family: i32,
    pub address: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsName {
    pub ifindex: i32,
    pub name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsRecord {
    pub ifindex: i32,
    pub class: u16,
    pub record_type: u16,
    pub data: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsServiceRecord {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub hostname: String,
    pub addresses: Vec<DnsAddress>,
    pub canonical: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolveHostnameOutput {
    pub addresses: Vec<DnsAddress>,
    pub canonical: String,
    pub flags: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolveAddressOutput {
    pub names: Vec<DnsName>,
    pub flags: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolveRecordOutput {
    pub records: Vec<DnsRecord>,
    pub flags: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolveServiceOutput {
    pub srv_data: Vec<DnsServiceRecord>,
    pub txt_data: Vec<Vec<u8>>,
    pub canonical_name: String,
    pub canonical_type: String,
    pub canonical_domain: String,
    pub flags: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct LinkOutput {
    pub path: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DnsMutationOutput {
    pub disposition: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServiceRegistrationOutput {
    pub service_path: String,
}

/// Dispatch all schema-declared resolver methods through systemd-resolved's
/// native org.freedesktop.resolve1.Manager API. The `_on` variant keeps the
/// connection injectable for isolated peer-bus tests.
pub async fn dispatch_dnsresolver_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let connection = zbus::Connection::system()
        .await
        .context("connect to system D-Bus")?;
    dispatch_dnsresolver_method_on(&connection, method, args).await
}

pub async fn dispatch_dnsresolver_method_on(
    connection: &zbus::Connection,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let manager = resolve1_manager(connection).await?;
    macro_rules! input {
        ($ty:ty, $msg:literal) => {
            serde_json::from_value::<$ty>(args.clone()).context($msg)?
        };
    }
    macro_rules! mutation {
        ($call:expr_2021) => {{
            $call.await?;
            Ok(serde_json::to_value(DnsMutationOutput {
                disposition: "accepted".to_string(),
            })?)
        }};
    }
    match method {
        "resolve_hostname" => {
            let i = input!(ResolveHostnameInput, "invalid resolve_hostname arguments");
            let r: (Vec<DnsAddress>, String, u64) = manager
                .call("ResolveHostname", &(i.ifindex, i.name, i.family, i.flags))
                .await?;
            Ok(serde_json::to_value(ResolveHostnameOutput {
                addresses: r.0,
                canonical: r.1,
                flags: r.2,
            })?)
        }
        "resolve_address" => {
            let i = input!(ResolveAddressInput, "invalid resolve_address arguments");
            let r: (Vec<DnsName>, u64) = manager
                .call("ResolveAddress", &(i.ifindex, i.family, i.address, i.flags))
                .await?;
            Ok(serde_json::to_value(ResolveAddressOutput {
                names: r.0,
                flags: r.1,
            })?)
        }
        "resolve_record" => {
            let i = input!(ResolveRecordInput, "invalid resolve_record arguments");
            let r: (Vec<DnsRecord>, u64) = manager
                .call(
                    "ResolveRecord",
                    &(i.ifindex, i.name, i.class, i.record_type, i.flags),
                )
                .await?;
            Ok(serde_json::to_value(ResolveRecordOutput {
                records: r.0,
                flags: r.1,
            })?)
        }
        "resolve_service" => {
            let i = input!(ResolveServiceInput, "invalid resolve_service arguments");
            let r: (
                Vec<DnsServiceRecord>,
                Vec<Vec<u8>>,
                String,
                String,
                String,
                u64,
            ) = manager
                .call(
                    "ResolveService",
                    &(
                        i.ifindex,
                        i.name,
                        i.service_type,
                        i.domain,
                        i.family,
                        i.flags,
                    ),
                )
                .await?;
            Ok(serde_json::to_value(ResolveServiceOutput {
                srv_data: r.0,
                txt_data: r.1,
                canonical_name: r.2,
                canonical_type: r.3,
                canonical_domain: r.4,
                flags: r.5,
            })?)
        }
        "get_link" => {
            let i = input!(GetLinkInput, "invalid get_link arguments");
            let path: zbus::zvariant::OwnedObjectPath =
                manager.call("GetLink", &(i.ifindex,)).await?;
            Ok(serde_json::to_value(LinkOutput {
                path: path.to_string(),
            })?)
        }
        "set_link_dns" => {
            let i = input!(SetLinkDNSInput, "invalid set_link_dns arguments");
            mutation!(manager.call::<_, _, ()>("SetLinkDNS", &(i.ifindex, i.addresses)))
        }

        "set_link_dns_ex" => {
            let i = input!(SetLinkDNSExInput, "invalid set_link_dns_ex arguments");
            mutation!(manager.call::<_, _, ()>("SetLinkDNSEx", &(i.ifindex, i.addresses)))
        }

        "set_link_domains" => {
            let i = input!(SetLinkDomainsInput, "invalid set_link_domains arguments");
            mutation!(manager.call::<_, _, ()>("SetLinkDomains", &(i.ifindex, i.domains)))
        }

        "set_link_default_route" => {
            let i = input!(
                SetLinkDefaultRouteInput,
                "invalid set_link_default_route arguments"
            );
            mutation!(manager.call::<_, _, ()>("SetLinkDefaultRoute", &(i.ifindex, i.enable)))
        }

        "set_link_llmnr" => {
            let i = input!(SetLinkLLMNRInput, "invalid set_link_llmnr arguments");
            mutation!(manager.call::<_, _, ()>("SetLinkLLMNR", &(i.ifindex, i.mode)))
        }

        "set_link_multicast_dns" => {
            let i = input!(
                SetLinkMulticastDNSInput,
                "invalid set_link_multicast_dns arguments"
            );
            mutation!(manager.call::<_, _, ()>("SetLinkMulticastDNS", &(i.ifindex, i.mode)))
        }

        "set_link_dns_over_tls" => {
            let i = input!(
                SetLinkDNSOverTLSInput,
                "invalid set_link_dns_over_tls arguments"
            );
            mutation!(manager.call::<_, _, ()>("SetLinkDNSOverTLS", &(i.ifindex, i.mode)))
        }

        "set_link_dnssec" => {
            let i = input!(SetLinkDNSSECInput, "invalid set_link_dnssec arguments");
            mutation!(manager.call::<_, _, ()>("SetLinkDNSSEC", &(i.ifindex, i.mode)))
        }

        "set_link_dnssec_nta" => {
            let i = input!(
                SetLinkDNSSECNegativeTrustAnchorsInput,
                "invalid set_link_dnssec_nta arguments"
            );
            mutation!(
                manager
                    .call::<_, _, ()>("SetLinkDNSSECNegativeTrustAnchors", &(i.ifindex, i.names))
            )
        }
        "revert_link" => {
            let i = input!(RevertLinkInput, "invalid revert_link arguments");
            mutation!(manager.call::<_, _, ()>("RevertLink", &(i.ifindex,)))
        }

        "register_service" => {
            let i = input!(RegisterServiceInput, "invalid register_service arguments");
            let path: zbus::zvariant::OwnedObjectPath = manager
                .call(
                    "RegisterService",
                    &(
                        i.id,
                        i.name_template,
                        i.type_,
                        i.port,
                        i.priority,
                        i.weight,
                        i.txt,
                    ),
                )
                .await?;
            Ok(serde_json::to_value(ServiceRegistrationOutput {
                service_path: path.to_string(),
            })?)
        }
        "unregister_service" => {
            let i = input!(
                UnregisterServiceInput,
                "invalid unregister_service arguments"
            );
            let path = zbus::zvariant::ObjectPath::try_from(i.service_path.as_str())
                .context("invalid service object path")?;
            mutation!(manager.call::<_, _, ()>("UnregisterService", &(path,)))
        }

        "reset_statistics" => {
            let _fixture_arg_1: ResetStatisticsInput =
                input!(ResetStatisticsInput, "invalid reset_statistics arguments");
            mutation!(manager.call::<_, _, ()>("ResetStatistics", &()))
        }

        "flush_caches" => {
            let _fixture_arg_2: FlushCachesInput =
                input!(FlushCachesInput, "invalid flush_caches arguments");
            mutation!(manager.call::<_, _, ()>("FlushCaches", &()))
        }

        "reset_server_features" => {
            let _fixture_arg_3: ResetServerFeaturesInput = input!(
                ResetServerFeaturesInput,
                "invalid reset_server_features arguments"
            );
            mutation!(manager.call::<_, _, ()>("ResetServerFeatures", &()))
        }

        _ => anyhow::bail!(
            "unknown dnsresolver method '{}'; no canonical backend dispatch",
            method
        ),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolveHostnameInput {
    pub ifindex: i32,
    pub name: String,
    pub family: i32,
    pub flags: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolveAddressInput {
    pub ifindex: i32,
    pub family: i32,
    pub address: Vec<u8>,
    pub flags: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolveRecordInput {
    pub ifindex: i32,
    pub name: String,
    pub class: u16,
    pub record_type: u16,
    pub flags: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolveServiceInput {
    pub ifindex: i32,
    pub name: String,
    #[serde(rename = "type")]
    pub service_type: String,
    pub domain: String,
    pub family: i32,
    pub flags: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetLinkInput {
    pub ifindex: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetLinkDNSInput {
    pub ifindex: i32,
    pub addresses: Vec<(i32, Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetLinkDNSExInput {
    pub ifindex: i32,
    pub addresses: Vec<(i32, Vec<u8>, u16, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetLinkDomainsInput {
    pub ifindex: i32,
    pub domains: Vec<(String, bool)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetLinkDefaultRouteInput {
    pub ifindex: i32,
    pub enable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetLinkLLMNRInput {
    pub ifindex: i32,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetLinkMulticastDNSInput {
    pub ifindex: i32,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetLinkDNSOverTLSInput {
    pub ifindex: i32,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetLinkDNSSECInput {
    pub ifindex: i32,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetLinkDNSSECNegativeTrustAnchorsInput {
    pub ifindex: i32,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RevertLinkInput {
    pub ifindex: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RegisterServiceInput {
    pub id: String,
    pub name_template: String,
    pub type_: String,
    pub port: u16,
    pub priority: u16,
    pub weight: u16,
    pub txt: Vec<std::collections::BTreeMap<String, Vec<u8>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnregisterServiceInput {
    pub service_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResetStatisticsInput {}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FlushCachesInput {}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResetServerFeaturesInput {}

pub(crate) fn dnsresolver_schema() -> PluginSchema {
    let mut schema = PluginSchema::builder("dnsresolver")
        .category("network")
        .version("2.0.0")
        .description("DNS resolver declaration state")
        .field(
            "version",
            FieldSchema {
                field_type: FieldType::Integer,
                required: false,
                description: "Schema version".to_string(),
                default: Some(simd_json::json!(1)),
                example: None,
                constraints: vec![Constraint::Min { value: 1.0 }],
                read_only: false,
                read_only_when: None,
            },
        )
        .field(
            "items",
            FieldSchema {
                field_type: FieldType::Array(Box::new(FieldType::Any)),
                required: true,
                description: "Resolver items".to_string(),
                default: Some(simd_json::json!([])),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        )
        .build();

    // org.freedesktop.resolve1.Manager methods
    // Spec: https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html
    schema.methods.insert(
        "resolve_hostname".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ResolveHostnameInput,
            ResolveHostnameOutput,
        >(
            "ResolveHostname",
            op_state_store::SideEffect::Read,
            true,
            "dnsresolver.read",
            "obs.software.dnsresolver.hostname.resolve@v1",
        ),
    );
    schema.methods.insert(
        "resolve_address".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ResolveAddressInput,
            ResolveAddressOutput,
        >(
            "ResolveAddress",
            op_state_store::SideEffect::Read,
            true,
            "dnsresolver.read",
            "obs.software.dnsresolver.address.resolve@v1",
        ),
    );
    schema.methods.insert(
        "resolve_record".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ResolveRecordInput,
            ResolveRecordOutput,
        >(
            "ResolveRecord",
            op_state_store::SideEffect::Read,
            true,
            "dnsresolver.read",
            "obs.software.dnsresolver.record.resolve@v1",
        ),
    );
    schema.methods.insert(
        "resolve_service".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ResolveServiceInput,
            ResolveServiceOutput,
        >(
            "ResolveService",
            op_state_store::SideEffect::Read,
            true,
            "dnsresolver.read",
            "obs.software.dnsresolver.service.resolve@v1",
        ),
    );
    schema.methods.insert(
        "get_link".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            GetLinkInput,
            LinkOutput,
        >(
            "GetLink",
            op_state_store::SideEffect::Read,
            true,
            "dnsresolver.read",
            "obs.software.dnsresolver.link.get@v1",
        ),
    );
    schema.methods.insert(
        "set_link_dns".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkDNSInput,
            DnsMutationOutput,
        >(
            "SetLinkDNS",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.set-dns@v1",
        ),
    );
    schema.methods.insert(
        "set_link_dns_ex".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkDNSExInput,
            DnsMutationOutput,
        >(
            "SetLinkDNSEx",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.set-dns-ex@v1",
        ),
    );
    schema.methods.insert(
        "set_link_domains".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkDomainsInput,
            DnsMutationOutput,
        >(
            "SetLinkDomains",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.set-domains@v1",
        ),
    );
    schema.methods.insert(
        "set_link_default_route".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkDefaultRouteInput,
            DnsMutationOutput,
        >(
            "SetLinkDefaultRoute",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.set-default-route@v1",
        ),
    );
    schema.methods.insert(
        "set_link_llmnr".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkLLMNRInput,
            DnsMutationOutput,
        >(
            "SetLinkLLMNR",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.set-llmnr@v1",
        ),
    );
    schema.methods.insert(
        "set_link_multicast_dns".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkMulticastDNSInput,
            DnsMutationOutput,
        >(
            "SetLinkMulticastDNS",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.set-mdns@v1",
        ),
    );
    schema.methods.insert(
        "set_link_dns_over_tls".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkDNSOverTLSInput,
            DnsMutationOutput,
        >(
            "SetLinkDNSOverTLS",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.set-dot@v1",
        ),
    );
    schema.methods.insert(
        "set_link_dnssec".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkDNSSECInput,
            DnsMutationOutput,
        >(
            "SetLinkDNSSEC",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.set-dnssec@v1",
        ),
    );
    schema.methods.insert(
        "set_link_dnssec_nta".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            SetLinkDNSSECNegativeTrustAnchorsInput,
            DnsMutationOutput,
        >(
            "SetLinkDNSSECNegativeTrustAnchors",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.set-dnssec-nta@v1",
        ),
    );
    schema.methods.insert(
        "revert_link".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RevertLinkInput,
            DnsMutationOutput,
        >(
            "RevertLink",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.link.revert@v1",
        ),
    );
    schema.methods.insert(
        "register_service".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RegisterServiceInput,
            ServiceRegistrationOutput,
        >(
            "RegisterService",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.service.register@v1",
        ),
    );
    schema.methods.insert(
        "unregister_service".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            UnregisterServiceInput,
            DnsMutationOutput,
        >(
            "UnregisterService",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.service.unregister@v1",
        ),
    );
    schema.methods.insert(
        "reset_statistics".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ResetStatisticsInput,
            DnsMutationOutput,
        >(
            "ResetStatistics",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.statistics.reset@v1",
        ),
    );
    schema.methods.insert(
        "flush_caches".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            FlushCachesInput,
            DnsMutationOutput,
        >(
            "FlushCaches",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.caches.flush@v1",
        ),
    );
    schema.methods.insert(
        "reset_server_features".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ResetServerFeaturesInput,
            DnsMutationOutput,
        >(
            "ResetServerFeatures",
            op_state_store::SideEffect::Mutation,
            false,
            "dnsresolver.write",
            "mut.software.dnsresolver.server-features.reset@v1",
        ),
    );

    schema.capabilities.insert(
        "dnsresolver.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "dnsresolver.read".to_string(),
            description: "Grants: resolve_hostname, resolve_address, resolve_record, resolve_service, get_link.".to_string(),
        },
    );
    schema.capabilities.insert(
        "dnsresolver.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "dnsresolver.write".to_string(),
            description: "Grants: set_link_dns, set_link_dns_ex, set_link_domains, set_link_default_route, set_link_llmnr, set_link_multicast_dns, set_link_dns_over_tls, set_link_dnssec, set_link_dnssec_nta, revert_link, register_service, unregister_service, reset_statistics, flush_caches, reset_server_features.".to_string(),
        },
    );

    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("dnsresolver", |_ctx| std::sync::Arc::new(DnsResolverPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::net::UnixStream;
    use zbus::connection;
    use zbus::zvariant::OwnedObjectPath;

    type CallLog = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

    struct ResolveFixture {
        calls: CallLog,
    }

    impl ResolveFixture {
        fn record(&self, method: &str, arguments: serde_json::Value) {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_string(), arguments));
        }
    }

    #[zbus::interface(name = "org.freedesktop.resolve1.Manager")]
    impl ResolveFixture {
        #[zbus(name = "ResolveHostname")]
        async fn resolve_hostname(
            &self,
            ifindex: i32,
            name: String,
            family: i32,
            flags: u64,
        ) -> (Vec<DnsAddress>, String, u64) {
            self.record(
                "ResolveHostname",
                serde_json::json!([ifindex, name, family, flags]),
            );
            (
                vec![DnsAddress {
                    ifindex: 2,
                    family: 2,
                    address: vec![127, 0, 0, 1],
                }],
                "example".into(),
                1,
            )
        }
        #[zbus(name = "ResolveAddress")]
        async fn resolve_address(
            &self,
            ifindex: i32,
            family: i32,
            address: Vec<u8>,
            flags: u64,
        ) -> (Vec<DnsName>, u64) {
            self.record(
                "ResolveAddress",
                serde_json::json!([ifindex, family, address, flags]),
            );
            (
                vec![DnsName {
                    ifindex: 2,
                    name: "example".into(),
                }],
                1,
            )
        }
        #[zbus(name = "ResolveRecord")]
        async fn resolve_record(
            &self,
            ifindex: i32,
            name: String,
            class: u16,
            record_type: u16,
            flags: u64,
        ) -> (Vec<DnsRecord>, u64) {
            self.record(
                "ResolveRecord",
                serde_json::json!([ifindex, name, class, record_type, flags]),
            );
            (
                vec![DnsRecord {
                    ifindex: 2,
                    class: 1,
                    record_type: 1,
                    data: vec![127, 0, 0, 1],
                }],
                1,
            )
        }
        #[zbus(name = "ResolveService")]
        async fn resolve_service(
            &self,
            ifindex: i32,
            name: String,
            service_type: String,
            domain: String,
            family: i32,
            flags: u64,
        ) -> (
            Vec<DnsServiceRecord>,
            Vec<Vec<u8>>,
            String,
            String,
            String,
            u64,
        ) {
            self.record(
                "ResolveService",
                serde_json::json!([ifindex, name, service_type, domain, family, flags]),
            );
            (
                vec![DnsServiceRecord {
                    priority: 1,
                    weight: 2,
                    port: 80,
                    hostname: "host".into(),
                    addresses: vec![],
                    canonical: "host".into(),
                }],
                vec![vec![1, 2]],
                "name".into(),
                "type".into(),
                "domain".into(),
                1,
            )
        }
        #[zbus(name = "GetLink")]
        async fn get_link(&self, ifindex: i32) -> OwnedObjectPath {
            self.record("GetLink", serde_json::json!([ifindex]));
            OwnedObjectPath::try_from("/org/freedesktop/resolve1/link/_2f2").unwrap()
        }

        #[zbus(name = "SetLinkDNSEx")]
        async fn set_link_dns_ex(&self, ifindex: i32, addresses: Vec<(i32, Vec<u8>, u16, String)>) {
            self.record("SetLinkDNSEx", serde_json::json!([ifindex, addresses]));
        }
        #[zbus(name = "SetLinkDomains")]
        async fn set_link_domains(&self, ifindex: i32, domains: Vec<(String, bool)>) {
            self.record("SetLinkDomains", serde_json::json!([ifindex, domains]));
        }
        #[zbus(name = "SetLinkDefaultRoute")]
        async fn set_link_default_route(&self, ifindex: i32, enable: bool) {
            self.record("SetLinkDefaultRoute", serde_json::json!([ifindex, enable]));
        }
        #[zbus(name = "SetLinkLLMNR")]
        async fn set_link_llmnr(&self, ifindex: i32, mode: String) {
            self.record("SetLinkLLMNR", serde_json::json!([ifindex, mode]));
        }
        #[zbus(name = "SetLinkMulticastDNS")]
        async fn set_link_multicast_dns(&self, ifindex: i32, mode: String) {
            self.record("SetLinkMulticastDNS", serde_json::json!([ifindex, mode]));
        }
        #[zbus(name = "SetLinkDNSOverTLS")]
        async fn set_link_dns_over_tls(&self, ifindex: i32, mode: String) {
            self.record("SetLinkDNSOverTLS", serde_json::json!([ifindex, mode]));
        }
        #[zbus(name = "SetLinkDNSSEC")]
        async fn set_link_dnssec(&self, ifindex: i32, mode: String) {
            self.record("SetLinkDNSSEC", serde_json::json!([ifindex, mode]));
        }
        #[zbus(name = "SetLinkDNSSECNegativeTrustAnchors")]
        async fn set_link_dnssec_nta(&self, ifindex: i32, names: Vec<String>) {
            self.record(
                "SetLinkDNSSECNegativeTrustAnchors",
                serde_json::json!([ifindex, names]),
            );
        }
        #[zbus(name = "RevertLink")]
        async fn revert_link(&self, ifindex: i32) {
            self.record("RevertLink", serde_json::json!([ifindex]));
        }
        #[zbus(name = "RegisterService")]
        // The fixture must implement the native D-Bus method's exact ABI.
        #[allow(clippy::too_many_arguments)]
        async fn register_service(
            &self,
            id: String,
            name_template: String,
            service_type: String,
            port: u16,
            priority: u16,
            weight: u16,
            txt: Vec<std::collections::BTreeMap<String, Vec<u8>>>,
        ) -> OwnedObjectPath {
            self.record(
                "RegisterService",
                serde_json::json!([id, name_template, service_type, port, priority, weight, txt]),
            );
            OwnedObjectPath::try_from("/org/freedesktop/resolve1/service/1").unwrap()
        }
        #[zbus(name = "UnregisterService")]
        async fn unregister_service(&self, service: OwnedObjectPath) {
            self.record("UnregisterService", serde_json::json!([service.as_str()]));
        }
        #[zbus(name = "ResetStatistics")]
        async fn reset_statistics(&self) {
            self.record("ResetStatistics", serde_json::json!([]));
        }
        #[zbus(name = "FlushCaches")]
        async fn flush_caches(&self) {
            self.record("FlushCaches", serde_json::json!([]));
        }
        #[zbus(name = "ResetServerFeatures")]
        async fn reset_server_features(&self) {
            self.record("ResetServerFeatures", serde_json::json!([]));
        }

        #[zbus(name = "SetLinkDNS")]
        async fn set_link_dns(&self, ifindex: i32, addresses: Vec<(i32, Vec<u8>)>) {
            self.record("SetLinkDNS", serde_json::json!([ifindex, addresses]));
        }
    }

    async fn fixture_connection() -> (zbus::Connection, zbus::Connection, CallLog) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (server_stream, client_stream) = UnixStream::pair().unwrap();
        let server_builder = connection::Builder::unix_stream(server_stream)
            .server(zbus::Guid::generate())
            .unwrap()
            .p2p();
        let client_builder = connection::Builder::unix_stream(client_stream).p2p();
        let (server, client) =
            tokio::try_join!(server_builder.build(), client_builder.build()).unwrap();
        server
            .object_server()
            .at(
                RESOLVE1_PATH,
                ResolveFixture {
                    calls: calls.clone(),
                },
            )
            .await
            .unwrap();
        (server, client, calls)
    }

    #[tokio::test]
    async fn manager_reads_and_link_mutations_use_typed_outputs() -> anyhow::Result<()> {
        let (_server, client, call_log) = fixture_connection().await;
        let link =
            dispatch_dnsresolver_method_on(&client, "get_link", &serde_json::json!({"ifindex": 2}))
                .await
                .unwrap();
        assert_eq!(link["path"], "/org/freedesktop/resolve1/link/_2f2");

        let changed = dispatch_dnsresolver_method_on(
            &client,
            "set_link_dns",
            &serde_json::json!({"ifindex": 2, "addresses": [[2, [127, 0, 0, 1]]]}),
        )
        .await
        .unwrap();
        assert_eq!(changed["disposition"], "accepted");
        assert!(changed.get("success").is_none());

        let calls = [
            (
                "resolve_hostname",
                serde_json::json!({"ifindex":2,"name":"example","family":0,"flags":0}),
            ),
            (
                "resolve_address",
                serde_json::json!({"ifindex":2,"family":2,"address":[127,0,0,1],"flags":0}),
            ),
            (
                "resolve_record",
                serde_json::json!({"ifindex":2,"name":"example","class":1,"record_type":1,"flags":0}),
            ),
            (
                "resolve_service",
                serde_json::json!({"ifindex":2,"name":"svc","type":"_http._tcp","domain":"local","family":0,"flags":0}),
            ),
            (
                "set_link_dns_ex",
                serde_json::json!({"ifindex":2,"addresses": [[2,[127,0,0,1],853,"dns.example"]]}),
            ),
            (
                "set_link_domains",
                serde_json::json!({"ifindex":2,"domains":[["example",true]]}),
            ),
            (
                "set_link_default_route",
                serde_json::json!({"ifindex":2,"enable":true}),
            ),
            (
                "set_link_llmnr",
                serde_json::json!({"ifindex":2,"mode":"yes"}),
            ),
            (
                "set_link_multicast_dns",
                serde_json::json!({"ifindex":2,"mode":"yes"}),
            ),
            (
                "set_link_dns_over_tls",
                serde_json::json!({"ifindex":2,"mode":"yes"}),
            ),
            (
                "set_link_dnssec",
                serde_json::json!({"ifindex":2,"mode":"yes"}),
            ),
            (
                "set_link_dnssec_nta",
                serde_json::json!({"ifindex":2,"names":["example"]}),
            ),
            ("revert_link", serde_json::json!({"ifindex":2})),
            (
                "register_service",
                serde_json::json!({"id":"test","name_template":"Test","type_":"_http._tcp","port":80,"priority":1,"weight":1,"txt":[]}),
            ),
            (
                "unregister_service",
                serde_json::json!({"service_path":"/org/freedesktop/resolve1/service/1"}),
            ),
            ("reset_statistics", serde_json::json!({})),
            ("flush_caches", serde_json::json!({})),
            ("reset_server_features", serde_json::json!({})),
        ];
        for (method, args) in calls {
            let output = dispatch_dnsresolver_method_on(&client, method, &args).await?;
            match method {
                "resolve_hostname" => {
                    assert_eq!(output["canonical"], "example");
                    assert_eq!(output["flags"], 1);
                    assert_eq!(output["addresses"][0]["ifindex"], 2);
                    assert_eq!(output["addresses"][0]["family"], 2);
                    assert_eq!(
                        output["addresses"][0]["address"],
                        serde_json::json!([127, 0, 0, 1])
                    );
                }
                "resolve_address" => {
                    assert_eq!(output["flags"], 1);
                    assert_eq!(output["names"][0]["ifindex"], 2);
                    assert_eq!(output["names"][0]["name"], "example");
                }
                "resolve_record" => {
                    assert_eq!(output["flags"], 1);
                    assert_eq!(output["records"][0]["ifindex"], 2);
                    assert_eq!(output["records"][0]["class"], 1);
                    assert_eq!(output["records"][0]["record_type"], 1);
                    assert_eq!(
                        output["records"][0]["data"],
                        serde_json::json!([127, 0, 0, 1])
                    );
                }
                "resolve_service" => {
                    assert_eq!(output["flags"], 1);
                    assert_eq!(output["canonical_name"], "name");
                    assert_eq!(output["canonical_type"], "type");
                    assert_eq!(output["canonical_domain"], "domain");
                    assert_eq!(output["txt_data"], serde_json::json!([[1, 2]]));
                    assert_eq!(output["srv_data"][0]["priority"], 1);
                    assert_eq!(output["srv_data"][0]["weight"], 2);
                    assert_eq!(output["srv_data"][0]["port"], 80);
                    assert_eq!(output["srv_data"][0]["hostname"], "host");
                }
                "register_service" => {
                    assert_eq!(
                        output["service_path"],
                        "/org/freedesktop/resolve1/service/1"
                    );
                }
                _ => {
                    assert_eq!(
                        output["disposition"], "accepted",
                        "{method} must report acceptance"
                    );
                    assert!(
                        output.get("success").is_none(),
                        "{method} must have a typed output"
                    );
                }
            }
        }
        let expected_calls = [
            "GetLink",
            "SetLinkDNS",
            "ResolveHostname",
            "ResolveAddress",
            "ResolveRecord",
            "ResolveService",
            "SetLinkDNSEx",
            "SetLinkDomains",
            "SetLinkDefaultRoute",
            "SetLinkLLMNR",
            "SetLinkMulticastDNS",
            "SetLinkDNSOverTLS",
            "SetLinkDNSSEC",
            "SetLinkDNSSECNegativeTrustAnchors",
            "RevertLink",
            "RegisterService",
            "UnregisterService",
            "ResetStatistics",
            "FlushCaches",
            "ResetServerFeatures",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        // Verify the native wire arguments as well as method names. A fixture
        // that acknowledges everything cannot detect omitted flags, swapped
        // indices or a mutation accidentally sent with empty configuration.
        let expected_arguments = serde_json::json!([
            [2],
            [2, [[2, [127, 0, 0, 1]]]],
            [2, "example", 0, 0],
            [2, 2, [127, 0, 0, 1], 0],
            [2, "example", 1, 1, 0],
            [2, "svc", "_http._tcp", "local", 0, 0],
            [2, [[2, [127, 0, 0, 1], 853, "dns.example"]]],
            [2, [["example", true]]],
            [2, true],
            [2, "yes"],
            [2, "yes"],
            [2, "yes"],
            [2, "yes"],
            [2, ["example"]],
            [2],
            ["test", "Test", "_http._tcp", 80, 1, 1, []],
            ["/org/freedesktop/resolve1/service/1"],
            [],
            [],
            []
        ]);
        let observed = call_log.lock().unwrap().clone();
        assert_eq!(observed.len(), expected_calls.len());
        for ((method, arguments), (expected_method, expected_arguments)) in observed.iter().zip(
            expected_calls
                .iter()
                .zip(expected_arguments.as_array().unwrap()),
        ) {
            assert_eq!(method, expected_method);
            assert_eq!(arguments, expected_arguments, "{method} native arguments");
        }
        Ok(())
    }

    #[tokio::test]
    async fn manager_errors_are_propagated() {
        let (server, client, _calls) = fixture_connection().await;
        drop(server);
        assert!(dispatch_dnsresolver_method_on(
            &client,
            "get_link",
            &serde_json::json!({"ifindex": 2}),
        )
        .await
        .is_err());
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "dnsresolver",
        contract_sha256: "fd48bbb027d3b745622c8195d6e049895f91f0fbce280b6f404738472a45caae",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","networking_infrastructure_systems","text_markup_structured_content","enumerations_sets_choice","financial_commerce","devops_cloud_sre"],"types":["record_ref","template","port","priority","dns_record","enum","ip_address","bitflags","hostname","cidr","version"],"restricted_reasons":["network"],"labels":[
{"run":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_input:flush_caches#/methods/flush_caches/args"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:get_link#/methods/get_link/args"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_link#/methods/get_link/args/properties/ifindex"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:register_service#/methods/register_service/args"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register_service#/methods/register_service/args/properties/id"]},
{"run":0,"category":2,"type":[1,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register_service#/methods/register_service/args/properties/name_template"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:register_service#/methods/register_service/args/properties/port"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:register_service#/methods/register_service/args/properties/priority"]},
{"run":0,"category":1,"type":[4,790],"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:register_service#/methods/register_service/args/properties/txt"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties/items"]},
{"run":0,"category":3,"type":[5,800],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register_service#/methods/register_service/args/properties/type_"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:register_service#/methods/register_service/args/properties/weight"]},
{"run":0,"secret":["no",60,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_input:reset_server_features#/methods/reset_server_features/args"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_input:reset_statistics#/methods/reset_statistics/args"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_address#/methods/resolve_address/args"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address"]},
{"run":0,"category":1,"type":[6,930],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address/items"]},
{"run":0,"category":3,"type":[5,750],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/family"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/flags"]},
{"run":0,"category":0,"type":[0,760],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/ifindex"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_hostname#/methods/resolve_hostname/args"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/family"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/flags"]},
{"run":0,"category":0,"type":[0,760],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/ifindex"]},
{"run":0,"category":1,"type":[8,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/name"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_record#/methods/resolve_record/args"]},
{"run":0,"category":3,"type":[5,700],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/class"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/flags"]},
{"run":0,"category":0,"type":[0,780],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/ifindex"]},
{"run":0,"category":1,"type":[8,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_record#/methods/resolve_record/args/properties/name"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/record_type"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_service#/methods/resolve_service/args"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_service#/methods/resolve_service/args/properties/domain"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/family"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/flags"]},
{"run":0,"category":0,"type":[0,810],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/ifindex"]},
{"run":0,"category":1,"type":[8,730],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:resolve_service#/methods/resolve_service/args/properties/name"]},
{"run":0,"category":3,"type":[5,770],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/type"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:revert_link#/methods/revert_link/args"]},
{"run":0,"category":0,"type":[0,790],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:revert_link#/methods/revert_link/args/properties/ifindex"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/enable"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/ifindex"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_dns#/methods/set_link_dns/args"]},
{"run":0,"category":1,"type":[6,770],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items"]},
{"run":0,"category":1,"type":[9,900],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/0"]},
{"run":0,"category":1,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1/items"]},
{"run":0,"category":0,"type":[0,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/ifindex"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args"]},
{"run":0,"category":1,"type":[6,770],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/0"]},
{"run":0,"category":1,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1/items"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/2"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/3"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/ifindex"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args"]},
{"run":0,"category":0,"type":[0,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/ifindex"]},
{"run":0,"category":3,"type":[5,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/mode"]},
{"run":0,"secret":["no",170,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/ifindex"]},
{"run":0,"category":3,"type":[5,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/mode"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args"]},
{"run":0,"category":0,"type":[0,830],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/ifindex"]},
{"run":0,"category":1,"type":[8,890],"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names"]},
{"run":0,"category":1,"type":[8,930],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names/items"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_domains#/methods/set_link_domains/args"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items"]},
{"run":0,"category":1,"type":[8,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/0"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/1"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/ifindex"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args"]},
{"run":0,"category":0,"type":[0,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/ifindex"]},
{"run":0,"category":3,"type":[5,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/mode"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/ifindex"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/mode"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:unregister_service#/methods/unregister_service/args"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:unregister_service#/methods/unregister_service/args/properties/service_path"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:flush_caches#/methods/flush_caches/returns"]},
{"run":0,"category":3,"type":[5,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:flush_caches#/methods/flush_caches/returns/properties/disposition"]},
{"run":0,"secret":["unresolved",140,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:get_link#/methods/get_link/returns"]},
{"run":0,"category":1,"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:get_link#/methods/get_link/returns/properties/path"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:register_service#/methods/register_service/returns"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:register_service#/methods/register_service/returns/properties/service_path"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:reset_server_features#/methods/reset_server_features/returns"]},
{"run":0,"category":3,"type":[5,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:reset_server_features#/methods/reset_server_features/returns/properties/disposition"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:reset_statistics#/methods/reset_statistics/returns"]},
{"run":0,"category":3,"type":[5,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:reset_statistics#/methods/reset_statistics/returns/properties/disposition"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",60,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_address#/methods/resolve_address/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/ifindex"]},
{"run":0,"category":1,"type":[8,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/name"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/flags"]},
{"run":0,"category":1,"type":[8,950],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names/items"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress"]},
{"run":0,"category":1,"type":[6,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address"]},
{"run":0,"category":1,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address/items","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address/items"]},
{"run":0,"category":3,"type":[5,710],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/family","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/family"]},
{"run":0,"category":0,"type":[0,820],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/ifindex","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/ifindex"]},
{"run":0,"category":1,"type":[6,990],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses/items"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/canonical"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/flags"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:resolve_record#/methods/resolve_record/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/class"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data/items"]},
{"run":0,"category":0,"type":[0,830],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/ifindex"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/record_type"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/flags"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records/items"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses/items"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/canonical"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/hostname"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/port"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/priority"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/weight"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_domain"]},
{"run":0,"category":1,"type":[8,840],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_name"]},
{"run":0,"category":3,"type":[5,800],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_type"]},
{"run":0,"category":3,"type":[7,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/flags"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data/items"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items/items"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:revert_link#/methods/revert_link/returns"]},
{"run":0,"category":3,"type":[5,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:revert_link#/methods/revert_link/returns/properties/disposition"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns"]},
{"run":0,"category":3,"type":[5,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns/properties/disposition"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:set_link_dns#/methods/set_link_dns/returns"]},
{"run":0,"category":3,"type":[5,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_link_dns#/methods/set_link_dns/returns/properties/disposition"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns"]},
{"run":0,"category":3,"type":[5,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns/properties/disposition"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns"]},
{"run":0,"category":3,"type":[5,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns/properties/disposition"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns"]},
{"run":0,"category":3,"type":[5,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns/properties/disposition"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns"]},
{"run":0,"category":3,"type":[5,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns/properties/disposition"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:set_link_domains#/methods/set_link_domains/returns"]},
{"run":0,"category":3,"type":[5,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_link_domains#/methods/set_link_domains/returns/properties/disposition"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns"]},
{"run":0,"category":3,"type":[5,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns/properties/disposition"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns"]},
{"run":0,"category":3,"type":[5,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns/properties/disposition"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:unregister_service#/methods/unregister_service/returns"]},
{"run":0,"category":3,"type":[5,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:unregister_service#/methods/unregister_service/returns/properties/disposition"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/items"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/items/field_type/array"]},
{"run":0,"category":0,"type":[10,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/version"]}
]}"####,
    }
}
// End source-owned Jev field context.
