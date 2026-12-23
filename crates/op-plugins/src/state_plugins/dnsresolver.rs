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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d982963113a91cc9b05354982519883d1f5963dc5e44a895a0f314944bc78fd","unstructured":"no"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a1b6b46a0b6042002e8e9fa6dea31ea61014567186e586c7fe0d99ffd81b1246","unstructured":"no"} */ pub family: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9d7e45d9ae2079f5e1e940dfe95db9e6d568caeacb25b7daa78a1fb788c2ca7","unstructured":"yes"} */ pub address: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsName {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7afc7e519f701baa1d1478dbdd2e7b334f1fc154888bbeb2ba0f877d0d290024","unstructured":"no"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a55bae7ca5a089c9a514b7ae3ea7381bc4cbe3dc173ae30bc92ec92ca99958d","unstructured":"yes"} */ pub name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8d778154e711dc0ef1124c5d9dd442e5d92cd051aea9ed161228c27424d2568","unstructured":"no"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19e0ddc77d0f82764e8aaa02f18b0060eea5a57b08e6e470f20bd606ec417e63","unstructured":"no"} */ pub class: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a96d57e93304581562c8250c39c16968f57cfa31757bfa57d2e062777606ab2","unstructured":"no"} */ pub record_type: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0aa782f3192414aa4b819ace43da098c2a205c3293e31d3218d95c0a190d81d8","unstructured":"yes"} */ pub data: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsServiceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fcc9b15d287e3a08eefdf40e6ef7635a169f09241a1f241562c3cb022ab437e","unstructured":"no"} */ pub priority: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a8802ece8c581c389419208c6939a685fc94cebe1e2e15f4fbf077f8bd8b99a","unstructured":"no"} */ pub weight: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f6d37434b35016d10244b0ac20b8d47fee37bd214c43364980df206f50921b5","unstructured":"no"} */ pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b16fc5e67ea4ec81075e40bf075b2371ffbf6a5dbf8a83647d8e58193a768085","unstructured":"yes"} */ pub hostname: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"46b08568836e780a0ccc3553393495404a19de3f4478386781d098670d833b59","unstructured":"yes"} */ pub addresses: Vec<DnsAddress>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46a4500a90312a0720afef75a1c83ccde722d508bb17785f9e2b104c60f589c5","unstructured":"yes"} */ pub canonical: String,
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
        annotations_json: r####"{
"group#2d982963113a91cc9b05354982519883d1f5963dc5e44a895a0f314944bc78fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d982963113a91cc9b05354982519883d1f5963dc5e44a895a0f314944bc78fd","unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/ifindex","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/ifindex"]},
"group#a1b6b46a0b6042002e8e9fa6dea31ea61014567186e586c7fe0d99ffd81b1246":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a1b6b46a0b6042002e8e9fa6dea31ea61014567186e586c7fe0d99ffd81b1246","unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/family","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/family"]},
"group#e9d7e45d9ae2079f5e1e940dfe95db9e6d568caeacb25b7daa78a1fb788c2ca7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9d7e45d9ae2079f5e1e940dfe95db9e6d568caeacb25b7daa78a1fb788c2ca7","unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address"]},
"group#7afc7e519f701baa1d1478dbdd2e7b334f1fc154888bbeb2ba0f877d0d290024":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7afc7e519f701baa1d1478dbdd2e7b334f1fc154888bbeb2ba0f877d0d290024","unstructured":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/ifindex"]},
"group#4a55bae7ca5a089c9a514b7ae3ea7381bc4cbe3dc173ae30bc92ec92ca99958d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a55bae7ca5a089c9a514b7ae3ea7381bc4cbe3dc173ae30bc92ec92ca99958d","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/name"]},
"group#a8d778154e711dc0ef1124c5d9dd442e5d92cd051aea9ed161228c27424d2568":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8d778154e711dc0ef1124c5d9dd442e5d92cd051aea9ed161228c27424d2568","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/ifindex"]},
"group#19e0ddc77d0f82764e8aaa02f18b0060eea5a57b08e6e470f20bd606ec417e63":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19e0ddc77d0f82764e8aaa02f18b0060eea5a57b08e6e470f20bd606ec417e63","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/class"]},
"group#0a96d57e93304581562c8250c39c16968f57cfa31757bfa57d2e062777606ab2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a96d57e93304581562c8250c39c16968f57cfa31757bfa57d2e062777606ab2","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/record_type"]},
"group#0aa782f3192414aa4b819ace43da098c2a205c3293e31d3218d95c0a190d81d8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0aa782f3192414aa4b819ace43da098c2a205c3293e31d3218d95c0a190d81d8","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data"]},
"group#3fcc9b15d287e3a08eefdf40e6ef7635a169f09241a1f241562c3cb022ab437e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fcc9b15d287e3a08eefdf40e6ef7635a169f09241a1f241562c3cb022ab437e","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/priority"]},
"group#5a8802ece8c581c389419208c6939a685fc94cebe1e2e15f4fbf077f8bd8b99a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a8802ece8c581c389419208c6939a685fc94cebe1e2e15f4fbf077f8bd8b99a","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/weight"]},
"group#0f6d37434b35016d10244b0ac20b8d47fee37bd214c43364980df206f50921b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f6d37434b35016d10244b0ac20b8d47fee37bd214c43364980df206f50921b5","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/port"]},
"group#b16fc5e67ea4ec81075e40bf075b2371ffbf6a5dbf8a83647d8e58193a768085":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b16fc5e67ea4ec81075e40bf075b2371ffbf6a5dbf8a83647d8e58193a768085","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/hostname"]},
"group#46b08568836e780a0ccc3553393495404a19de3f4478386781d098670d833b59":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"46b08568836e780a0ccc3553393495404a19de3f4478386781d098670d833b59","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses"]},
"group#46a4500a90312a0720afef75a1c83ccde722d508bb17785f9e2b104c60f589c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46a4500a90312a0720afef75a1c83ccde722d508bb17785f9e2b104c60f589c5","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/canonical"]},
"group#7a6b03048f0db755f9ed9647384cdd72291ae5c5fab11bebc317e5c4cbbf5f8c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a6b03048f0db755f9ed9647384cdd72291ae5c5fab11bebc317e5c4cbbf5f8c","unstructured":"no","targets":["state#/fields/version"]},
"group#3da49482b62bc75901848570dd1fed70b699ce3b9bff8839891912d9055a597c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3da49482b62bc75901848570dd1fed70b699ce3b9bff8839891912d9055a597c","unstructured":"yes","targets":["state#/fields/items"]},
"group#890667ac28dbb3710f2e197ebbe111e8a2f17bba20ef485567a58216faad71b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"890667ac28dbb3710f2e197ebbe111e8a2f17bba20ef485567a58216faad71b9","unstructured":"yes","targets":["state#/fields/items/field_type/array"]},
"group#390d71ee173d8b6de9ed502c38d65e33e9e4fca426095b83e27e8f1f91d7c171":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"390d71ee173d8b6de9ed502c38d65e33e9e4fca426095b83e27e8f1f91d7c171","unstructured":"yes","targets":["method_input:flush_caches#/methods/flush_caches/args"]},
"group#2bb0f18f2583e93592f3ee630000df559f0ea67d966fce36b423fc85626b9d6c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2bb0f18f2583e93592f3ee630000df559f0ea67d966fce36b423fc85626b9d6c","unstructured":"yes","targets":["method_result:flush_caches#/methods/flush_caches/returns"]},
"group#4a60fefdd4b0f1e0d7461c01df97b7b9cce6d67fe5706d2baa2deadf0d969616":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4a60fefdd4b0f1e0d7461c01df97b7b9cce6d67fe5706d2baa2deadf0d969616","unstructured":"yes","targets":["method_result:flush_caches#/methods/flush_caches/returns/properties/disposition"]},
"group#e75978dad1569f06030d6a23553b4d27daaa8f657d19efb41b40ea11de14f4fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e75978dad1569f06030d6a23553b4d27daaa8f657d19efb41b40ea11de14f4fd","unstructured":"yes","targets":["method_input:get_link#/methods/get_link/args"]},
"group#572adab9c51e67dad99403bf1be7c0dd79903341bc84e467cdfa3cb0bb55faf1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"572adab9c51e67dad99403bf1be7c0dd79903341bc84e467cdfa3cb0bb55faf1","unstructured":"no","targets":["method_input:get_link#/methods/get_link/args/properties/ifindex"]},
"group#35e14156cea2293e4fa32d52183fd25d9cbf3c0a76bb4234f51f2f450c401c32":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"35e14156cea2293e4fa32d52183fd25d9cbf3c0a76bb4234f51f2f450c401c32","unstructured":"yes","targets":["method_result:get_link#/methods/get_link/returns"]},
"group#575d3f3e7f51492950f03e66b45a78c0dd45a25df85d7879b129cedf3888bf59":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"575d3f3e7f51492950f03e66b45a78c0dd45a25df85d7879b129cedf3888bf59","unstructured":"yes","targets":["method_result:get_link#/methods/get_link/returns/properties/path"]},
"group#f774fc1b5cba9b6931dfa2d71cfc140714910e8daf09f7464e090d72dde1f249":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f774fc1b5cba9b6931dfa2d71cfc140714910e8daf09f7464e090d72dde1f249","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args"]},
"group#8bb1123cc9ba39eaaacaa1ceba25d960809edfed93c740b098f774bf720f596b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8bb1123cc9ba39eaaacaa1ceba25d960809edfed93c740b098f774bf720f596b","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/id"]},
"group#c495398ffd97d9f6868460cd9a499effcc19d181df4e53495c897d0527e73278":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c495398ffd97d9f6868460cd9a499effcc19d181df4e53495c897d0527e73278","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/name_template"]},
"group#14e2876e69cdead871091cf0b69c4a7fa58b8878cc40585a9e42048a2a3ae705":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"14e2876e69cdead871091cf0b69c4a7fa58b8878cc40585a9e42048a2a3ae705","unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/port"]},
"group#92af570a2758cf23289c725a2c759b52b3a057581eeea20d21be3cd50cb1c320":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"92af570a2758cf23289c725a2c759b52b3a057581eeea20d21be3cd50cb1c320","unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/priority"]},
"group#615b5c2f3f64743934aaa1f71f3071547f3ed32f46d7f2af3ab13e171f6ade60":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"615b5c2f3f64743934aaa1f71f3071547f3ed32f46d7f2af3ab13e171f6ade60","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/txt"]},
"group#e4c7ff95b120d96a1dbafef7e6bf702c58c79f4e8dac6c7370001bb8e72d9f1b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4c7ff95b120d96a1dbafef7e6bf702c58c79f4e8dac6c7370001bb8e72d9f1b","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items"]},
"group#f8ebc6aa74523edc036c8368917c76360ff7e47fa14e9edb37a6067d26e12a96":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f8ebc6aa74523edc036c8368917c76360ff7e47fa14e9edb37a6067d26e12a96","unstructured":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties"]},
"group#b576b3fa0b1e3bc7d05fdb00c639ecf2fbdfa480bea04f0948bed2c4ab570cc3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b576b3fa0b1e3bc7d05fdb00c639ecf2fbdfa480bea04f0948bed2c4ab570cc3","unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties/items"]},
"group#53e1a1747d733b3285e9a5bbae428f0ae2ac30d6e73c24bb38b53e1d0f0d5845":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53e1a1747d733b3285e9a5bbae428f0ae2ac30d6e73c24bb38b53e1d0f0d5845","unstructured":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/type_"]},
"group#d0fb4aa86bbd807f8c9298832c9f4b9a5f71f9f7854fab13b396b94f76f41b93":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0fb4aa86bbd807f8c9298832c9f4b9a5f71f9f7854fab13b396b94f76f41b93","unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/weight"]},
"group#c27173c6c9d30cd9def81485a10f573fe3a0ba1f47c037fc0a6c19c3c76e57ee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c27173c6c9d30cd9def81485a10f573fe3a0ba1f47c037fc0a6c19c3c76e57ee","unstructured":"yes","targets":["method_result:register_service#/methods/register_service/returns"]},
"group#9c20c4bbbc6b8c2e6ab3ff503c3894cf9ce1fdf2dfe3f1595ed322f55be32ce0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c20c4bbbc6b8c2e6ab3ff503c3894cf9ce1fdf2dfe3f1595ed322f55be32ce0","unstructured":"yes","targets":["method_result:register_service#/methods/register_service/returns/properties/service_path"]},
"group#c5646b56b5aa96a9cedd445e1f55c19be66bac9c6207f32be82d4aa846117b01":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5646b56b5aa96a9cedd445e1f55c19be66bac9c6207f32be82d4aa846117b01","unstructured":"yes","targets":["method_input:reset_server_features#/methods/reset_server_features/args"]},
"group#c853f094bea6a79c485af8ab4fa1f11abb57aedbee8d3a7de6a476d0cde0d83d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c853f094bea6a79c485af8ab4fa1f11abb57aedbee8d3a7de6a476d0cde0d83d","unstructured":"yes","targets":["method_result:reset_server_features#/methods/reset_server_features/returns"]},
"group#583a700247211cb81a314c73697b761de746daa108de2efc443a336a619e4c3b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"583a700247211cb81a314c73697b761de746daa108de2efc443a336a619e4c3b","unstructured":"yes","targets":["method_result:reset_server_features#/methods/reset_server_features/returns/properties/disposition"]},
"group#15b35f204c730006fa1dc933bd7fd8790e3b21293aa295742c56ec8185f4da9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"15b35f204c730006fa1dc933bd7fd8790e3b21293aa295742c56ec8185f4da9e","unstructured":"yes","targets":["method_input:reset_statistics#/methods/reset_statistics/args"]},
"group#00c006a88bb3d8fab92250d877776a0a9cb2d69d99e71baa39f8c3163ad306f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"00c006a88bb3d8fab92250d877776a0a9cb2d69d99e71baa39f8c3163ad306f2","unstructured":"yes","targets":["method_result:reset_statistics#/methods/reset_statistics/returns"]},
"group#ef06b675a451d6d668e7a7d662fe21d4f7714c8db6bc26ea085f1c8826c37dc2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ef06b675a451d6d668e7a7d662fe21d4f7714c8db6bc26ea085f1c8826c37dc2","unstructured":"yes","targets":["method_result:reset_statistics#/methods/reset_statistics/returns/properties/disposition"]},
"group#77b2dbb5c0d0134b48cab37c1a0f1a0830a26420a86d72be9909c517101b8453":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"77b2dbb5c0d0134b48cab37c1a0f1a0830a26420a86d72be9909c517101b8453","unstructured":"yes","targets":["method_input:resolve_address#/methods/resolve_address/args"]},
"group#92a3753c13068d00239d4a58f51827b8aadfb9f6823323c97ad0942e97365dc1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92a3753c13068d00239d4a58f51827b8aadfb9f6823323c97ad0942e97365dc1","unstructured":"yes","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address"]},
"group#4fbb128ea3dd0dd970f7ce20394327c466bb72661d941469f28f580a36427704":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fbb128ea3dd0dd970f7ce20394327c466bb72661d941469f28f580a36427704","unstructured":"unresolved","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address/items"]},
"group#0b340ca5e0add7ce8e83141358432cf668aabdfc842bc7d1d0e85af559d5a470":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b340ca5e0add7ce8e83141358432cf668aabdfc842bc7d1d0e85af559d5a470","unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/family"]},
"group#e36d4f2443aef61eff3421932bac1c20aa020b4c4b4dd9c7746da44c827cf742":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e36d4f2443aef61eff3421932bac1c20aa020b4c4b4dd9c7746da44c827cf742","unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/flags"]},
"group#af2af79f18ed0d344ae14c140ad3c871e0042f114618b80274d451601e6f93d8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af2af79f18ed0d344ae14c140ad3c871e0042f114618b80274d451601e6f93d8","unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/ifindex"]},
"group#87743fd7f9d34ecd59362feba1079d7c1d1dce548617dabb2d932538f38aa9ec":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"87743fd7f9d34ecd59362feba1079d7c1d1dce548617dabb2d932538f38aa9ec","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns"]},
"group#f40c4abae4a125469f007f1b476df249875941dc2b641bcbda6b9fcfec958340":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f40c4abae4a125469f007f1b476df249875941dc2b641bcbda6b9fcfec958340","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName"]},
"group#ecae324f2402f88f9ad0c8548974d3b65f95d5e9f300b265efc06a91f06e0baf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecae324f2402f88f9ad0c8548974d3b65f95d5e9f300b265efc06a91f06e0baf","unstructured":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/flags"]},
"group#88a931d7cee4d9e4626b21c9109e9c0d3e2f07d916faf162b31020b601574339":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88a931d7cee4d9e4626b21c9109e9c0d3e2f07d916faf162b31020b601574339","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names"]},
"group#41c3dd318e0c92f9377f358a21b0f4d491334e20bf101a3b0fc59c932f632a5d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41c3dd318e0c92f9377f358a21b0f4d491334e20bf101a3b0fc59c932f632a5d","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names/items"]},
"group#d85d1dbc6ab92472b467b35b0673cf3759ed1fd458fd72146f9b1c636195fd3f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d85d1dbc6ab92472b467b35b0673cf3759ed1fd458fd72146f9b1c636195fd3f","unstructured":"yes","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args"]},
"group#4b3f2af77ade0049385f120a2c70e8dde0cdcd3aa2f83cf346a44437648b8e6f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b3f2af77ade0049385f120a2c70e8dde0cdcd3aa2f83cf346a44437648b8e6f","unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/family"]},
"group#123465a059a70990b77315061454185a043402251c224bfb0330ecebdccd6c04":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"123465a059a70990b77315061454185a043402251c224bfb0330ecebdccd6c04","unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/flags"]},
"group#9aa453ac7852a79be91a0e04a683bea35667498bf953587bd6dbde7856a13933":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9aa453ac7852a79be91a0e04a683bea35667498bf953587bd6dbde7856a13933","unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/ifindex"]},
"group#1215af4ab7c11841ab714c701d61bfa47224a17b03b6d13f26a3b655cf594fb4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1215af4ab7c11841ab714c701d61bfa47224a17b03b6d13f26a3b655cf594fb4","unstructured":"yes","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/name"]},
"group#36c8763a8451e99f8309ad03c6ae1d9db2f0f36025f7ece66c6d4526096a73a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36c8763a8451e99f8309ad03c6ae1d9db2f0f36025f7ece66c6d4526096a73a3","unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns"]},
"group#34dad1bf8c24f50688a6e675d2bbfabf949f11fa397bcefd16b2af8e80288012":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_1","chunk_sha256":"3a9e5cc4450e3278f455172d47c2c9a5dea680ec3f64fe5951ad23f996065dc3","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"34dad1bf8c24f50688a6e675d2bbfabf949f11fa397bcefd16b2af8e80288012","unstructured":"unresolved","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress"]},
"group#aa2b0dd08f09a33b7b37b8b38be7f773eb2ca9c36e0afc2deb02ae8fc651f9b8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa2b0dd08f09a33b7b37b8b38be7f773eb2ca9c36e0afc2deb02ae8fc651f9b8","unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address/items","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address/items"]},
"group#470ea5fea7d08b01de4cf409cfdac72474b4e621f0359d30a242e8d37c5de921":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"470ea5fea7d08b01de4cf409cfdac72474b4e621f0359d30a242e8d37c5de921","unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses"]},
"group#6e9cbf34b461395934a99b9e219e3243b893ae327a0564b7105cfe60e68362ab":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_3","chunk_sha256":"b3a166f69ede7fe953be7e089811b878eafb69fad83df9730d8c71df8ac3c918","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6e9cbf34b461395934a99b9e219e3243b893ae327a0564b7105cfe60e68362ab","unstructured":"unresolved","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses/items"]},
"group#19b964678e2ca7e2dd4efad7d9600d5a9379e6befa74420149ec72b1a9fda59b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19b964678e2ca7e2dd4efad7d9600d5a9379e6befa74420149ec72b1a9fda59b","unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/canonical"]},
"group#9ff24195666e24b77b05e4a06cf6c0fce07d3d4c5892df857aa67aa2eb590615":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ff24195666e24b77b05e4a06cf6c0fce07d3d4c5892df857aa67aa2eb590615","unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/flags"]},
"group#0d64ab286cf5d511e0d0fb55ca22ce786963fd7dcdcba463a105aa2abaf5a33b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0d64ab286cf5d511e0d0fb55ca22ce786963fd7dcdcba463a105aa2abaf5a33b","unstructured":"yes","targets":["method_input:resolve_record#/methods/resolve_record/args"]},
"group#f2214abd9d3fd9c59d71d68dafd11efde7912c9c61b097b96a8b69c5b187c219":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2214abd9d3fd9c59d71d68dafd11efde7912c9c61b097b96a8b69c5b187c219","unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/class"]},
"group#4e005299e7b373b7566c52e94a240eb1c5b829cd08f511c48beafe43ebe34a0f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e005299e7b373b7566c52e94a240eb1c5b829cd08f511c48beafe43ebe34a0f","unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/flags"]},
"group#cb623ef2f6217af20d7655da57ca81215db123e1791a6a8380c64ff52c9b0fdc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb623ef2f6217af20d7655da57ca81215db123e1791a6a8380c64ff52c9b0fdc","unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/ifindex"]},
"group#0aea162e6cc0c2f2be4266e935576655f8457495b8acee76f28ea327202ef568":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0aea162e6cc0c2f2be4266e935576655f8457495b8acee76f28ea327202ef568","unstructured":"yes","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/name"]},
"group#abfba9f54df8786ce18621b0880ec1eb1eb29de32523a54990b8047dc1c7c675":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abfba9f54df8786ce18621b0880ec1eb1eb29de32523a54990b8047dc1c7c675","unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/record_type"]},
"group#7c1aeb5a3aa6658c8c96c21fab6524e50fdb1af4f57bcc392139ec5d4444b47e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c1aeb5a3aa6658c8c96c21fab6524e50fdb1af4f57bcc392139ec5d4444b47e","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns"]},
"group#fe3c4b7e36f69e42a9fb0176de62845005e01183c7d19e8a5fd0a7f08dfb157b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fe3c4b7e36f69e42a9fb0176de62845005e01183c7d19e8a5fd0a7f08dfb157b","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord"]},
"group#3dd72170510e0608fee90e5d1cdbd260ddf29b22f6e3e675cd7be697d2237014":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dd72170510e0608fee90e5d1cdbd260ddf29b22f6e3e675cd7be697d2237014","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data/items"]},
"group#c6cfafb42e12bce3e255909ecaf2b98a7ee1c79a6cdb8906f128c91f779c74f9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6cfafb42e12bce3e255909ecaf2b98a7ee1c79a6cdb8906f128c91f779c74f9","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/flags"]},
"group#b7617b0b90de0632d943c3a789649c43d398b0eb23d57caae9c7bda24bddc78f":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_4","chunk_sha256":"e0e6c7b8bd867d865b858575c9371595b450b747f1a70801f16fe46808f264d0","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"b7617b0b90de0632d943c3a789649c43d398b0eb23d57caae9c7bda24bddc78f","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records"]},
"group#b630357846bf50d68e082c1fd9c06bd715af8aba9899bb9c77688a221bb86db5":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"b630357846bf50d68e082c1fd9c06bd715af8aba9899bb9c77688a221bb86db5","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records/items"]},
"group#956d3d4d5c86f1590101e65a30c6c123d06ba99c10e144225753089450c7ecb9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"956d3d4d5c86f1590101e65a30c6c123d06ba99c10e144225753089450c7ecb9","unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args"]},
"group#acbcd72aff3b1d92cebb0ca2d9687fc50b2d7d2c9c5cfe55231a5d666b5053b4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"acbcd72aff3b1d92cebb0ca2d9687fc50b2d7d2c9c5cfe55231a5d666b5053b4","unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/domain"]},
"group#8fcd9dda6c33db900423f4d48dbd635cf9070b0bd09e6542c99ffd2c5ebc09cb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fcd9dda6c33db900423f4d48dbd635cf9070b0bd09e6542c99ffd2c5ebc09cb","unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/family"]},
"group#4b1db0fb0c30ce05fd2484bf3894c10d67c9dac06a17c0b64522fb0ddede8f6b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4b1db0fb0c30ce05fd2484bf3894c10d67c9dac06a17c0b64522fb0ddede8f6b","unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/flags"]},
"group#c74ba0b3c0ef402414fbf91ebbd5db817f027791e0923b1beed0fc8c8f3ad6a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c74ba0b3c0ef402414fbf91ebbd5db817f027791e0923b1beed0fc8c8f3ad6a3","unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/ifindex"]},
"group#8a06ca225b84672cc47e7c4c911d5bba9a145b5fe0b3d206add6153e68dd210d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a06ca225b84672cc47e7c4c911d5bba9a145b5fe0b3d206add6153e68dd210d","unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/name"]},
"group#4a73efc13645f2f32beffdcc0ed8ea2f2dd2475be1c7765e2ddcaa6c87ea1844":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a73efc13645f2f32beffdcc0ed8ea2f2dd2475be1c7765e2ddcaa6c87ea1844","unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/type"]},
"group#b8c4ef79cc42cb5fac9da0d1ea30d7aaf35afe16fd9229fde74f80d0842de10b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b8c4ef79cc42cb5fac9da0d1ea30d7aaf35afe16fd9229fde74f80d0842de10b","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns"]},
"group#f40ce156b4b85ed65a883cea8ae00fedd9cd8ce8b76911a984b34756a7a79ad0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f40ce156b4b85ed65a883cea8ae00fedd9cd8ce8b76911a984b34756a7a79ad0","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord"]},
"group#af8a05fe861783c153e994e27afeb06d8499fe17e26a64cdea7d19d710448965":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af8a05fe861783c153e994e27afeb06d8499fe17e26a64cdea7d19d710448965","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses/items"]},
"group#36e8762c7130d2544acf369014a5783c3eeb6a3844ad2aefebc99e1655f03c07":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36e8762c7130d2544acf369014a5783c3eeb6a3844ad2aefebc99e1655f03c07","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_domain"]},
"group#0acab2ec4f225cc6b1ab3fc2f766ff5bbe91a162da4299b3710121ea281eefa3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0acab2ec4f225cc6b1ab3fc2f766ff5bbe91a162da4299b3710121ea281eefa3","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_name"]},
"group#6c1976df404dad258ecdb7a527b41f1f7724b4b99407f3c4db1740e0de4a3762":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c1976df404dad258ecdb7a527b41f1f7724b4b99407f3c4db1740e0de4a3762","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_type"]},
"group#157229c9335e20b4ca46ab28c1c86b6c9a250b59c382bcacf5456fec80be1427":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"157229c9335e20b4ca46ab28c1c86b6c9a250b59c382bcacf5456fec80be1427","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/flags"]},
"group#8a68869c1acd04e78cc25d0e2b5da4792852af1b31dd4cc0ec9f94e29193b582":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_2","chunk_sha256":"a100c9a98a8a5864e69b92156942781ca3662bf62614a25f26ce7ac3c8c8b344","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8a68869c1acd04e78cc25d0e2b5da4792852af1b31dd4cc0ec9f94e29193b582","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data"]},
"group#141f7e0b9ec47629939b89c63b7a9c3c502a29ac8f01c680e98dfe1749bb82b2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"141f7e0b9ec47629939b89c63b7a9c3c502a29ac8f01c680e98dfe1749bb82b2","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data/items"]},
"group#cdd222722a45c19da12af366dcc52128085ea82d3ba9227caf453df3ade0557a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdd222722a45c19da12af366dcc52128085ea82d3ba9227caf453df3ade0557a","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data"]},
"group#cccf3fac1797e3846bb7241f68b7604e80778b9e54094f92384f6145cccb5026":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cccf3fac1797e3846bb7241f68b7604e80778b9e54094f92384f6145cccb5026","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items"]},
"group#ff970c18efe74b38e6cde74dc3bc2e9d85e3e067e7b3674982ce2185a4b37c74":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff970c18efe74b38e6cde74dc3bc2e9d85e3e067e7b3674982ce2185a4b37c74","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items/items"]},
"group#0879f45495cc6c209f07803805546511145dc8e1e0ac35fa3d7616c307ea0675":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0879f45495cc6c209f07803805546511145dc8e1e0ac35fa3d7616c307ea0675","unstructured":"yes","targets":["method_input:revert_link#/methods/revert_link/args"]},
"group#83440306ba557385f7c82653afa44415a435d3fe1a2e05a1e11f553f49f55075":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83440306ba557385f7c82653afa44415a435d3fe1a2e05a1e11f553f49f55075","unstructured":"no","targets":["method_input:revert_link#/methods/revert_link/args/properties/ifindex"]},
"group#a2253b7a0b1442cf2b95233b29469620d775f67ccbeb240a61dda37b3b1f622f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a2253b7a0b1442cf2b95233b29469620d775f67ccbeb240a61dda37b3b1f622f","unstructured":"yes","targets":["method_result:revert_link#/methods/revert_link/returns"]},
"group#5656431ebead163a9ed6897f71de446a055644501a24f36440293ab0f2a867a5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5656431ebead163a9ed6897f71de446a055644501a24f36440293ab0f2a867a5","unstructured":"yes","targets":["method_result:revert_link#/methods/revert_link/returns/properties/disposition"]},
"group#e4fdfe6780269627a60cb959b6f323592fbf17f58ee6cbe78bf78f5ece1a6d1f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4fdfe6780269627a60cb959b6f323592fbf17f58ee6cbe78bf78f5ece1a6d1f","unstructured":"yes","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args"]},
"group#80190f13529adb54b9509845e180973fcc974f74ef0f806a23206698d42ec0a0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80190f13529adb54b9509845e180973fcc974f74ef0f806a23206698d42ec0a0","unstructured":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/enable"]},
"group#76e991dac2bf1e5843a2339f9b5b820169da7d4c6312e8aeaf447bdcb39b7338":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76e991dac2bf1e5843a2339f9b5b820169da7d4c6312e8aeaf447bdcb39b7338","unstructured":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/ifindex"]},
"group#e8342ab3da533068fc8266bcd2500f0d4e43d5d6cb751d3c2094d47b4407f251":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e8342ab3da533068fc8266bcd2500f0d4e43d5d6cb751d3c2094d47b4407f251","unstructured":"yes","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns"]},
"group#1f0f11287ebb4f2b934b265432117fb7b6749f0939ad5e5200f75aa1bceb36ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1f0f11287ebb4f2b934b265432117fb7b6749f0939ad5e5200f75aa1bceb36ad","unstructured":"yes","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns/properties/disposition"]},
"group#4bb84e5287d2185863ecdfdb42e07df15c873b24f786d113165d4cb1139c244d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4bb84e5287d2185863ecdfdb42e07df15c873b24f786d113165d4cb1139c244d","unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args"]},
"group#097e9cb498a5cada49675ffa4441a0d68c163a78676f54a2f2d7d836d72bc6fe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"097e9cb498a5cada49675ffa4441a0d68c163a78676f54a2f2d7d836d72bc6fe","unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses"]},
"group#4f449bc6975b1911ed45d87804b34e2b78c5f3523bdedd24cc64d0eea2185a51":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4f449bc6975b1911ed45d87804b34e2b78c5f3523bdedd24cc64d0eea2185a51","unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items"]},
"group#af5120fccc51b200058e6388d39b4ff01fb2cd864d684b1c9b356b8193117c3d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af5120fccc51b200058e6388d39b4ff01fb2cd864d684b1c9b356b8193117c3d","unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/0"]},
"group#b71837d807722af960ede9ef903268b1c4d4a532d5206af7a3633ac563a6e052":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b71837d807722af960ede9ef903268b1c4d4a532d5206af7a3633ac563a6e052","unstructured":"unresolved","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1"]},
"group#8982c96eb3fdc0ae569d426de36d4cbf9157ca649217c4ccb3854fd7438408cc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8982c96eb3fdc0ae569d426de36d4cbf9157ca649217c4ccb3854fd7438408cc","unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1/items"]},
"group#52896f43d06987aaa88a07d9b215d21e25d1e05b7d62d789d34ccdb6f2dc3199":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52896f43d06987aaa88a07d9b215d21e25d1e05b7d62d789d34ccdb6f2dc3199","unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/ifindex"]},
"group#14212eb410adea09eb53cbe77084e9381153bbc2d59b05f8fb908c8be7463898":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14212eb410adea09eb53cbe77084e9381153bbc2d59b05f8fb908c8be7463898","unstructured":"yes","targets":["method_result:set_link_dns#/methods/set_link_dns/returns"]},
"group#0210e51466aa7bc80634e48cf34f478034f22989a3cc69314de47f5b519ff1ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0210e51466aa7bc80634e48cf34f478034f22989a3cc69314de47f5b519ff1ad","unstructured":"yes","targets":["method_result:set_link_dns#/methods/set_link_dns/returns/properties/disposition"]},
"group#71801f6d2de80b70ac87f5ff5549e07cb2d98c8b11aade9ba94bb50d6cda9bae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"71801f6d2de80b70ac87f5ff5549e07cb2d98c8b11aade9ba94bb50d6cda9bae","unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args"]},
"group#1ec81f0a0c3d1c6860536b019afb1c516ac4537e0827bdae0b51f54ddf4090e8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ec81f0a0c3d1c6860536b019afb1c516ac4537e0827bdae0b51f54ddf4090e8","unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses"]},
"group#ad08d7866c48109a3c24369b222fed820b582e210686fa6af7ede904852850bb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad08d7866c48109a3c24369b222fed820b582e210686fa6af7ede904852850bb","unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items"]},
"group#23151fdb4bb83ec12e67ec9f852edb920e574fdedd916ad0e95ecfd5043e340e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23151fdb4bb83ec12e67ec9f852edb920e574fdedd916ad0e95ecfd5043e340e","unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/0"]},
"group#e3b3da85e84f676f8af77d4280d1179b96b0f97564c5e30bf7e5de9955ffe371":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3b3da85e84f676f8af77d4280d1179b96b0f97564c5e30bf7e5de9955ffe371","unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1"]},
"group#149ee53a5088bad39f4fea8adc2df0927417be1554f415a45e07f589f7d2f458":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"149ee53a5088bad39f4fea8adc2df0927417be1554f415a45e07f589f7d2f458","unstructured":"no","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1/items"]},
"group#e9c2b5d7800d3d8a144e36c9cf66025b07a24c29d329c1e5bef933811bc4d350":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9c2b5d7800d3d8a144e36c9cf66025b07a24c29d329c1e5bef933811bc4d350","unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/2"]},
"group#46028adc31291fb799996628883beef7aa05e00c12e3cba2d0f5a9ab2c00499e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46028adc31291fb799996628883beef7aa05e00c12e3cba2d0f5a9ab2c00499e","unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/3"]},
"group#24cb8299c5361bd7fc57b6df8421ffcccedfad56c9878c41a8c6eca422a5aee6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24cb8299c5361bd7fc57b6df8421ffcccedfad56c9878c41a8c6eca422a5aee6","unstructured":"no","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/ifindex"]},
"group#ad4f2676d4c98770a67cd5497f38ad058581c2ffabe5d1631b1b78623f4357e9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad4f2676d4c98770a67cd5497f38ad058581c2ffabe5d1631b1b78623f4357e9","unstructured":"yes","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns"]},
"group#1e0d456367e251dc1d15212abf9122e26c01f9ffc0e36050ebd26741ce7f2767":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1e0d456367e251dc1d15212abf9122e26c01f9ffc0e36050ebd26741ce7f2767","unstructured":"yes","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns/properties/disposition"]},
"group#61838d4951b94794cca7e5c020fde3219c9acb64d2c07fada07e6d9c11673421":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61838d4951b94794cca7e5c020fde3219c9acb64d2c07fada07e6d9c11673421","unstructured":"yes","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args"]},
"group#9942e7c7e82863b3b0630679b031fcf5d74f450729e65f51ee8bbb2579449648":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9942e7c7e82863b3b0630679b031fcf5d74f450729e65f51ee8bbb2579449648","unstructured":"no","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/ifindex"]},
"group#ad5d033c1d02c78fcafe25aa62639e6adda395fddc8ba3e18f5a9c42574a9487":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad5d033c1d02c78fcafe25aa62639e6adda395fddc8ba3e18f5a9c42574a9487","unstructured":"yes","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/mode"]},
"group#78ff518ecbf6390287332c7a2855d746a5880f84e3f1c49482c8f0a6892dba77":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"78ff518ecbf6390287332c7a2855d746a5880f84e3f1c49482c8f0a6892dba77","unstructured":"yes","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns"]},
"group#5d3f3f789d76d144924030380a8fdf283c09a17dc2b0b7256c972b896c05456b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5d3f3f789d76d144924030380a8fdf283c09a17dc2b0b7256c972b896c05456b","unstructured":"yes","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns/properties/disposition"]},
"group#410c51bba5ac81d575b29b18d1037cd3c201f89591d71b430a0256ab711c607c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"410c51bba5ac81d575b29b18d1037cd3c201f89591d71b430a0256ab711c607c","unstructured":"yes","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args"]},
"group#915d0414bc545c7d89e434c50334483ae8a32df21212f68f43d0e4035b08b1f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"915d0414bc545c7d89e434c50334483ae8a32df21212f68f43d0e4035b08b1f1","unstructured":"no","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/ifindex"]},
"group#ccef919845691fb93ce20d59a39dbd3a928f45a531e82d8c90ab838cd019b780":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccef919845691fb93ce20d59a39dbd3a928f45a531e82d8c90ab838cd019b780","unstructured":"yes","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/mode"]},
"group#31e740d74c243a5bb884284cf4c59396cdf1e4ec7fe0881b33b9eff0b589894e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31e740d74c243a5bb884284cf4c59396cdf1e4ec7fe0881b33b9eff0b589894e","unstructured":"yes","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns"]},
"group#77a429fa248637f5a8282bfa5b6806ec6af70d9456552d1ad4c60c5f9266f382":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"77a429fa248637f5a8282bfa5b6806ec6af70d9456552d1ad4c60c5f9266f382","unstructured":"yes","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns/properties/disposition"]},
"group#84283888b96e1759973aad85859cdd68847c999e72c3c9869c68c404bda8888f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"84283888b96e1759973aad85859cdd68847c999e72c3c9869c68c404bda8888f","unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args"]},
"group#350d8f50bb68cabb6a38b089ae4be03ce95a33aa95b4d66c77fbdd4e8988d27c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"350d8f50bb68cabb6a38b089ae4be03ce95a33aa95b4d66c77fbdd4e8988d27c","unstructured":"unresolved","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/ifindex"]},
"group#f3df893ee0240e3359501230d0f9c6d1fb2c482b9d807ab986694a3d6c38943f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3df893ee0240e3359501230d0f9c6d1fb2c482b9d807ab986694a3d6c38943f","unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names"]},
"group#747725d7e8e87ac558aba77093270f197e56142d27aa3d6239a5aadfb73c8a07":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"747725d7e8e87ac558aba77093270f197e56142d27aa3d6239a5aadfb73c8a07","unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names/items"]},
"group#8b5a804beb5e9baa6d59b43697ff9e1d0fea075ee5a2dee4265b96702a142ccd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b5a804beb5e9baa6d59b43697ff9e1d0fea075ee5a2dee4265b96702a142ccd","unstructured":"yes","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns"]},
"group#567c52252b9363854e99f808c14647045528e3f0c4de8fe676b41e1e9eef773e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"567c52252b9363854e99f808c14647045528e3f0c4de8fe676b41e1e9eef773e","unstructured":"yes","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns/properties/disposition"]},
"group#c819699af64a632b12de9dda4b34429ebfcdeac42b4cdfda4d2b4f1f9e82c760":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c819699af64a632b12de9dda4b34429ebfcdeac42b4cdfda4d2b4f1f9e82c760","unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args"]},
"group#0e58aab800b59fd01c4cb031b30eea4f7530b96b8e58c5da09b8a4ba696ef686":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_2","chunk_sha256":"60bbb04aa0d148a51e18dbf2d548313433eced3234dcd52eaf3276959e6b40d3","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0e58aab800b59fd01c4cb031b30eea4f7530b96b8e58c5da09b8a4ba696ef686","unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains"]},
"group#b3f459833ad7be34bf5b4f82ff6d9a8d9ba3554c35d1d662fdfa07003848c4ac":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b3f459833ad7be34bf5b4f82ff6d9a8d9ba3554c35d1d662fdfa07003848c4ac","unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items"]},
"group#0cc8a2a8394f1cd9def8efd6557116841bee0fb5eccf13c0ce20319d9eecd24a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0cc8a2a8394f1cd9def8efd6557116841bee0fb5eccf13c0ce20319d9eecd24a","unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/0"]},
"group#9b7b4e4c3a926fb5f3699cbcaa2b3bf5ab2bd0a3b6da239cf1df20e129dbad43":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_2513","chunk_sha256":"5f3066b3d0a93a320aa357bc066103b7fe8568218003458261a720045382bc5c","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9b7b4e4c3a926fb5f3699cbcaa2b3bf5ab2bd0a3b6da239cf1df20e129dbad43","unstructured":"no","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/1"]},
"group#a9d89c004e630fe8eeeae707f8209ce3bc82ee7dcee42b655b63afc08d1251e8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9d89c004e630fe8eeeae707f8209ce3bc82ee7dcee42b655b63afc08d1251e8","unstructured":"unresolved","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/ifindex"]},
"group#2fdcaea5c84e0da79a7fcf3d3ee8325d1a6116ce42c7b1e89a16e74324eb7b5f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2fdcaea5c84e0da79a7fcf3d3ee8325d1a6116ce42c7b1e89a16e74324eb7b5f","unstructured":"yes","targets":["method_result:set_link_domains#/methods/set_link_domains/returns"]},
"group#358b44ddf6d7b52a33be76b91c1ab5cf9dfcf4214a21d2aed4391df038f0e241":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"358b44ddf6d7b52a33be76b91c1ab5cf9dfcf4214a21d2aed4391df038f0e241","unstructured":"yes","targets":["method_result:set_link_domains#/methods/set_link_domains/returns/properties/disposition"]},
"group#4b8a5cce4d4ba37e6174285bade3cb5235b2bf1c5f2444361b0a011e636a8e55":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4b8a5cce4d4ba37e6174285bade3cb5235b2bf1c5f2444361b0a011e636a8e55","unstructured":"yes","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args"]},
"group#2d99277cc755a40e7d28d30c9a87828772e7e10cc6fd4b2656dfe55703bd2f0c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d99277cc755a40e7d28d30c9a87828772e7e10cc6fd4b2656dfe55703bd2f0c","unstructured":"no","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/ifindex"]},
"group#0b0d1b9e6c9fa0e9603b1e67e1bb4ef08c9729e43e6f79d7207587401cb07e68":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0b0d1b9e6c9fa0e9603b1e67e1bb4ef08c9729e43e6f79d7207587401cb07e68","unstructured":"yes","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/mode"]},
"group#35aa08033e3e68aaac2021e43b5df735dc1662f0df8f08254b253d78220b9709":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"35aa08033e3e68aaac2021e43b5df735dc1662f0df8f08254b253d78220b9709","unstructured":"yes","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns"]},
"group#50a78c018f5406d67f8f7ffe651ff12f0330fc57689195f8efaab0d3d7ab6485":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"50a78c018f5406d67f8f7ffe651ff12f0330fc57689195f8efaab0d3d7ab6485","unstructured":"yes","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns/properties/disposition"]},
"group#6486c1b50b7184a6322240794fdac4228a4aa48a4d5570ff9426b7c8d729ff74":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6486c1b50b7184a6322240794fdac4228a4aa48a4d5570ff9426b7c8d729ff74","unstructured":"yes","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args"]},
"group#74b449b419122b177c7b75441d396718c5f3222ebedcb522d2562813a6e36e5a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74b449b419122b177c7b75441d396718c5f3222ebedcb522d2562813a6e36e5a","unstructured":"no","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/ifindex"]},
"group#a8b01d37783b8af18e463610cc7a5d11cb1e6fce8e295b8731de3563700d7377":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a8b01d37783b8af18e463610cc7a5d11cb1e6fce8e295b8731de3563700d7377","unstructured":"yes","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/mode"]},
"group#2442264ca4b1e36f4b983726c0c6098354bf006b92d9582842aa0e297efc2c33":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2442264ca4b1e36f4b983726c0c6098354bf006b92d9582842aa0e297efc2c33","unstructured":"yes","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns"]},
"group#ede1a95390ef57a0a5bcccebdfd8aafe3ee2d30aec9e81e5264c2f7495869c52":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ede1a95390ef57a0a5bcccebdfd8aafe3ee2d30aec9e81e5264c2f7495869c52","unstructured":"yes","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns/properties/disposition"]},
"group#51309d59da7a9e34bb7004351078367f335f60c26348a34a4f2a0b3f2627f515":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"51309d59da7a9e34bb7004351078367f335f60c26348a34a4f2a0b3f2627f515","unstructured":"yes","targets":["method_input:unregister_service#/methods/unregister_service/args"]},
"group#0093a4f2336ad1bfc24035170842528ef42860ace88a2b17979ec2ab5964c1ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0093a4f2336ad1bfc24035170842528ef42860ace88a2b17979ec2ab5964c1ad","unstructured":"yes","targets":["method_input:unregister_service#/methods/unregister_service/args/properties/service_path"]},
"group#5e0c124103d231da8c2d77dbeb55a49241aadd6eb497754b9a98bb9af397447f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5e0c124103d231da8c2d77dbeb55a49241aadd6eb497754b9a98bb9af397447f","unstructured":"yes","targets":["method_result:unregister_service#/methods/unregister_service/returns"]},
"group#a6e7727f2905dd8304888f549decad19ea7cf732a4ce5ba224eb44fbcef1c34b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a6e7727f2905dd8304888f549decad19ea7cf732a4ce5ba224eb44fbcef1c34b","unstructured":"yes","targets":["method_result:unregister_service#/methods/unregister_service/returns/properties/disposition"]}
}"####,
    }
}
// End source-owned Jev field context.
