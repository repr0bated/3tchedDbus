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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3f660f57e5a8418131a7146ba2ed17c53e46632071e27cfb92d6029aeb787dc","st":[29,770,3],"unstructured":"no","semantic_type_hint":"index"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"909895f2686e33328e069023243278bac5ba2473ddeb93cddcf9ff283c9a01a4","st":[30,560,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub family: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3f16539f2db576f8d7b5d02c892c373d35841c28acde238f393e9c14b03acf2","st":[3,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub address: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsName {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa4b5e5968a7fbdb81e5f9c023382d0bb1df022c5e8a424679dd477917300f74","st":[29,770,3],"unstructured":"no","semantic_type_hint":"index"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"395693e3a58e35833664e87167ebb75c1e5aada3335a2b893cf6cb236d5bde19","st":[66,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8226cba11800e87fd2ecc93f35269a90a5642a82cfd318422ea4ec1e2545ff5","st":[29,800,3],"unstructured":"no","semantic_type_hint":"index"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9641a5e8935cbd45f080c0f594df8d50f34c9599528caa14c33127b7ea40eb1","st":[30,860,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub class: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ea7e1fdaa76a14230a2f09af30814289f64bd3a9ea3ae6f87c9380d2111ccc5","st":[19,650,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ pub record_type: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"97d3945052475d06150ce26612061043a243b9d93d9109e7e23183e01f382d40","st":[3,670,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub data: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsServiceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74675e2af3275c7438a12b7b8d49c72a55ebb4c821d3278c4cea53b1e342e132","st":[30,840,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub priority: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5009348e865e8a090a043d82dc244418d3755f42b61d7ae1ea3fba6f6560a35","st":[30,960,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub weight: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d3846fe557214380291071c7e1f8c84808554f713f0b91f40e90d620020a398","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a9e4e8f4a4c8f93df8615f96dcd61e2c385d6dfa93d5c8803127a173636228c9","st":[28,960,1],"unstructured":"yes","semantic_type_hint":"hostname"} */ pub hostname: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"df228cb7f2c3a2579500b0e7b7461579d19df268c88671dc12925b491e44ad5b","st":[3,860,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub addresses: Vec<DnsAddress>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5b78b039edadb93cd736edd64a43e74cb9b94c2fde354d449fcf1d833e9ecc6","st":[28,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub canonical: String,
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
"group#e3f660f57e5a8418131a7146ba2ed17c53e46632071e27cfb92d6029aeb787dc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3f660f57e5a8418131a7146ba2ed17c53e46632071e27cfb92d6029aeb787dc","st":[29,770,3],"unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/ifindex","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/ifindex"]},
"group#909895f2686e33328e069023243278bac5ba2473ddeb93cddcf9ff283c9a01a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"909895f2686e33328e069023243278bac5ba2473ddeb93cddcf9ff283c9a01a4","st":[30,560,3],"unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/family","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/family"]},
"group#b3f16539f2db576f8d7b5d02c892c373d35841c28acde238f393e9c14b03acf2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3f16539f2db576f8d7b5d02c892c373d35841c28acde238f393e9c14b03acf2","st":[3,590,3],"unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address"]},
"group#aa4b5e5968a7fbdb81e5f9c023382d0bb1df022c5e8a424679dd477917300f74":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa4b5e5968a7fbdb81e5f9c023382d0bb1df022c5e8a424679dd477917300f74","st":[29,770,3],"unstructured":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/ifindex"]},
"group#395693e3a58e35833664e87167ebb75c1e5aada3335a2b893cf6cb236d5bde19":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"395693e3a58e35833664e87167ebb75c1e5aada3335a2b893cf6cb236d5bde19","st":[66,440,3],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/name"]},
"group#d8226cba11800e87fd2ecc93f35269a90a5642a82cfd318422ea4ec1e2545ff5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8226cba11800e87fd2ecc93f35269a90a5642a82cfd318422ea4ec1e2545ff5","st":[29,800,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/ifindex"]},
"group#b9641a5e8935cbd45f080c0f594df8d50f34c9599528caa14c33127b7ea40eb1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9641a5e8935cbd45f080c0f594df8d50f34c9599528caa14c33127b7ea40eb1","st":[30,860,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/class"]},
"group#7ea7e1fdaa76a14230a2f09af30814289f64bd3a9ea3ae6f87c9380d2111ccc5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ea7e1fdaa76a14230a2f09af30814289f64bd3a9ea3ae6f87c9380d2111ccc5","st":[19,650,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/record_type"]},
"group#97d3945052475d06150ce26612061043a243b9d93d9109e7e23183e01f382d40":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"97d3945052475d06150ce26612061043a243b9d93d9109e7e23183e01f382d40","st":[3,670,3],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data"]},
"group#74675e2af3275c7438a12b7b8d49c72a55ebb4c821d3278c4cea53b1e342e132":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74675e2af3275c7438a12b7b8d49c72a55ebb4c821d3278c4cea53b1e342e132","st":[30,840,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/priority"]},
"group#f5009348e865e8a090a043d82dc244418d3755f42b61d7ae1ea3fba6f6560a35":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5009348e865e8a090a043d82dc244418d3755f42b61d7ae1ea3fba6f6560a35","st":[30,960,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/weight"]},
"group#0d3846fe557214380291071c7e1f8c84808554f713f0b91f40e90d620020a398":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d3846fe557214380291071c7e1f8c84808554f713f0b91f40e90d620020a398","st":[50,1000,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/port"]},
"group#a9e4e8f4a4c8f93df8615f96dcd61e2c385d6dfa93d5c8803127a173636228c9":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a9e4e8f4a4c8f93df8615f96dcd61e2c385d6dfa93d5c8803127a173636228c9","st":[28,960,1],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/hostname"]},
"group#df228cb7f2c3a2579500b0e7b7461579d19df268c88671dc12925b491e44ad5b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"df228cb7f2c3a2579500b0e7b7461579d19df268c88671dc12925b491e44ad5b","st":[3,860,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses"]},
"group#d5b78b039edadb93cd736edd64a43e74cb9b94c2fde354d449fcf1d833e9ecc6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5b78b039edadb93cd736edd64a43e74cb9b94c2fde354d449fcf1d833e9ecc6","st":[28,630,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/canonical"]},
"group#4ccc13a633a747e48c09327e1483917dfec3ee18583b8bb8374954d255356f5f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ccc13a633a747e48c09327e1483917dfec3ee18583b8bb8374954d255356f5f","st":[76,960,1],"unstructured":"no","targets":["state#/fields/version"]},
"group#a341ff793024b8afd8a1cedaaf6df5560ba8a96e50a9f47c1e76d07ec1df6644":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a341ff793024b8afd8a1cedaaf6df5560ba8a96e50a9f47c1e76d07ec1df6644","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/items"]},
"group#a441b5627fe7e67d4ef2d0f858762fcd34975ccb083759e8bf9c8ad568bc6cc4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a441b5627fe7e67d4ef2d0f858762fcd34975ccb083759e8bf9c8ad568bc6cc4","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/items/field_type/array"]},
"group#235b35988229100a882d14c52917d1bbed65d23fa0254fdd6a198ef703078e2b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"235b35988229100a882d14c52917d1bbed65d23fa0254fdd6a198ef703078e2b","st":[65,1000,2],"unstructured":"yes","targets":["method_input:flush_caches#/methods/flush_caches/args"]},
"group#b86271d636c7d7d99df24bc361d12c4e7c1e59908bbbbc7713b5c7446fa9112b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b86271d636c7d7d99df24bc361d12c4e7c1e59908bbbbc7713b5c7446fa9112b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:flush_caches#/methods/flush_caches/returns"]},
"group#46bb9c1c8ce2b4294674aff8cef897efe729bab82eda286e3cffb712154f5424":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"46bb9c1c8ce2b4294674aff8cef897efe729bab82eda286e3cffb712154f5424","st":[64,800,3],"unstructured":"yes","targets":["method_result:flush_caches#/methods/flush_caches/returns/properties/disposition"]},
"group#1f0b63b5ae0d4f2ee9b40f70d7c8eec99a21044b9b4415a019b1a525ed897d9d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1f0b63b5ae0d4f2ee9b40f70d7c8eec99a21044b9b4415a019b1a525ed897d9d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_link#/methods/get_link/args"]},
"group#cce53fe6715592de63cbf20c68e71485d81221d6bdc52c55165c1254a525396d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cce53fe6715592de63cbf20c68e71485d81221d6bdc52c55165c1254a525396d","st":[29,730,3],"unstructured":"no","targets":["method_input:get_link#/methods/get_link/args/properties/ifindex"]},
"group#4dd9a8db8d43dd4343890104ab021dcb5323114c86a20ee21026418c0af6fdb1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4dd9a8db8d43dd4343890104ab021dcb5323114c86a20ee21026418c0af6fdb1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_link#/methods/get_link/returns"]},
"group#7758bbe44cb4dd3188886f4f079ce1ae5a93a9dbbf3dc620825b4ec43b98ee8e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7758bbe44cb4dd3188886f4f079ce1ae5a93a9dbbf3dc620825b4ec43b98ee8e","st":[22,540,3],"unstructured":"yes","targets":["method_result:get_link#/methods/get_link/returns/properties/path"]},
"group#23ce7a3a899ef1cf52d6c418bbe0b29fa0cc08b0a1525ca2dba28f8691f28d59":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"23ce7a3a899ef1cf52d6c418bbe0b29fa0cc08b0a1525ca2dba28f8691f28d59","st":[65,1000,2],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args"]},
"group#f1a03d7f1a05cd33c81ec54c9673aa8a961a9a6903d950908334ec731f6ff1a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f1a03d7f1a05cd33c81ec54c9673aa8a961a9a6903d950908334ec731f6ff1a9","st":[57,730,3],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/id"]},
"group#56d2a8ef5243fd0d61ca32f834b38754af0f5dca996bbd6b888455058aaaefcf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56d2a8ef5243fd0d61ca32f834b38754af0f5dca996bbd6b888455058aaaefcf","st":[66,390,3],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/name_template"]},
"group#356cdebb6222d8aec6648bd9b220dc10a4a9fbb1a0e06b50354aa6ec2d1452de":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"356cdebb6222d8aec6648bd9b220dc10a4a9fbb1a0e06b50354aa6ec2d1452de","st":[50,1000,3],"unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/port"]},
"group#de69def03bfbd24f162f1b20b87f71703fdef99069eb6012889e6c126d3ae787":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"de69def03bfbd24f162f1b20b87f71703fdef99069eb6012889e6c126d3ae787","st":[30,880,3],"unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/priority"]},
"group#0eb976647e5ee522cb1e71c46ca10ebc45a5de21bf16763313466243c5fed7ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[30,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0eb976647e5ee522cb1e71c46ca10ebc45a5de21bf16763313466243c5fed7ed","st":[3,850,3],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/txt"]},
"group#127594ca879577c05dd153ce1c91367eb8d038f89b30895455902f05bf1ddad0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"127594ca879577c05dd153ce1c91367eb8d038f89b30895455902f05bf1ddad0","st":[65,1000,2],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items"]},
"group#09d456a8995a3397fe718ef0956e41f95c21db4375f9e04a4f0517be209b3256":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"09d456a8995a3397fe718ef0956e41f95c21db4375f9e04a4f0517be209b3256","st":[3,1000,2],"unstructured":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties"]},
"group#3f8d93aa16ab1ed1823ae2aceaf73988c86987f69e934634bb1b2bdfccc8bbfb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f8d93aa16ab1ed1823ae2aceaf73988c86987f69e934634bb1b2bdfccc8bbfb","st":[30,750,3],"unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties/items"]},
"group#9b1460a1f7308e7ad62d5a899b884a561d04fd45145bee1ee807931e9a4d652b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b1460a1f7308e7ad62d5a899b884a561d04fd45145bee1ee807931e9a4d652b","st":[19,630,3],"unstructured":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/type_"]},
"group#c533c75882465d98b9edd2945b4a19ea34b1ccde0958561e8604728e71d931ea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c533c75882465d98b9edd2945b4a19ea34b1ccde0958561e8604728e71d931ea","st":[30,930,3],"unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/weight"]},
"group#3ee5623ca6094db275ea4c759c32f72d337598d73dcca7bdf7a7a27011cfa4f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ee5623ca6094db275ea4c759c32f72d337598d73dcca7bdf7a7a27011cfa4f8","st":[65,1000,2],"unstructured":"yes","targets":["method_result:register_service#/methods/register_service/returns"]},
"group#db17329b06984a57381b4192fa46a2efcc49fad1fc1013edac7f1992730c4ac6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db17329b06984a57381b4192fa46a2efcc49fad1fc1013edac7f1992730c4ac6","st":[22,330,3],"unstructured":"yes","targets":["method_result:register_service#/methods/register_service/returns/properties/service_path"]},
"group#fe9cae80a603611fd0a49baf0aec56d0357fe1cb45ec37a303a6ca48854b9039":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fe9cae80a603611fd0a49baf0aec56d0357fe1cb45ec37a303a6ca48854b9039","st":[65,1000,2],"unstructured":"yes","targets":["method_input:reset_server_features#/methods/reset_server_features/args"]},
"group#5398043de328cfd40b0584879392b7cb8cea24e928a0d2d573da2ae5062292de":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5398043de328cfd40b0584879392b7cb8cea24e928a0d2d573da2ae5062292de","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reset_server_features#/methods/reset_server_features/returns"]},
"group#8749e6f2ec98ecda99f3948344707ee24a3bd18f14f890a37ef31927c72670df":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8749e6f2ec98ecda99f3948344707ee24a3bd18f14f890a37ef31927c72670df","st":[64,820,3],"unstructured":"yes","targets":["method_result:reset_server_features#/methods/reset_server_features/returns/properties/disposition"]},
"group#cb994024f43c435173f7975494be2feea0b61a002639e83eb284c6cc0390b4f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cb994024f43c435173f7975494be2feea0b61a002639e83eb284c6cc0390b4f3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:reset_statistics#/methods/reset_statistics/args"]},
"group#c30672e8b827b7f3b8c22db99bd4d1a506e7cdb51db8dc5d61beb9e8dc2da8e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c30672e8b827b7f3b8c22db99bd4d1a506e7cdb51db8dc5d61beb9e8dc2da8e8","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reset_statistics#/methods/reset_statistics/returns"]},
"group#8b8525d821177f31e498423c17a905e550bea7818e96a9a2552544d3008db565":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8b8525d821177f31e498423c17a905e550bea7818e96a9a2552544d3008db565","st":[64,690,3],"unstructured":"yes","targets":["method_result:reset_statistics#/methods/reset_statistics/returns/properties/disposition"]},
"group#26c75e0a892746a23518855e0c0e9d21e3e875eefc7ee3c687083bc5bafd0ef3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"26c75e0a892746a23518855e0c0e9d21e3e875eefc7ee3c687083bc5bafd0ef3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve_address#/methods/resolve_address/args"]},
"group#41e08dbec5db2d3a8c2c7d0e1d92f480a4bf531cbf381ce7c0aa5261d9b4f63d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41e08dbec5db2d3a8c2c7d0e1d92f480a4bf531cbf381ce7c0aa5261d9b4f63d","st":[31,440,3],"unstructured":"yes","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address"]},
"group#adb59c2e29a46e8a385fef86517fa6e2da3b748b460fd35975512bbe86677a46":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,1000],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adb59c2e29a46e8a385fef86517fa6e2da3b748b460fd35975512bbe86677a46","st":[30,480,3],"unstructured":"unresolved","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address/items"]},
"group#c6cc817099a380a875ee9beab0d444a6fcc50ff6489f6c95b9899755d5fd67cd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6cc817099a380a875ee9beab0d444a6fcc50ff6489f6c95b9899755d5fd67cd","st":[30,700,3],"unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/family"]},
"group#1dbb1a06f5b2e1185025cf900281d1468bba5e3e7c633270203e38bf319b1c14":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1dbb1a06f5b2e1185025cf900281d1468bba5e3e7c633270203e38bf319b1c14","st":[30,980,3],"unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/flags"]},
"group#6bbf6ee7db3b2a6708f8970948c8764f3d50831dc060f3b76855acf86654e370":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bbf6ee7db3b2a6708f8970948c8764f3d50831dc060f3b76855acf86654e370","st":[29,760,3],"unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/ifindex"]},
"group#1d535b464d2e1269ca2d3ee6b75309bda49e42f271b0ad3acbae2706bb9d1773":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d535b464d2e1269ca2d3ee6b75309bda49e42f271b0ad3acbae2706bb9d1773","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns"]},
"group#8ec131d0137adc0219effc46172962c7ccb70928fed2935e1e632d5008380701":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8ec131d0137adc0219effc46172962c7ccb70928fed2935e1e632d5008380701","st":[65,820,3],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName"]},
"group#9d40300e9c7a22c236f36438baf9df2ca15397dd50dd1a63486cab9b60f86a07":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d40300e9c7a22c236f36438baf9df2ca15397dd50dd1a63486cab9b60f86a07","st":[30,900,3],"unstructured":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/flags"]},
"group#39d72867f8e3a64278a7a4ea6b195e67b7bd996e3302e32e4615d40b53fae7cd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39d72867f8e3a64278a7a4ea6b195e67b7bd996e3302e32e4615d40b53fae7cd","st":[3,600,3],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names"]},
"group#f85b121cc5ce4e8a928c1328f4bdf0d9d4a25f2c714d2e3c000e160a7b5ed4ab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f85b121cc5ce4e8a928c1328f4bdf0d9d4a25f2c714d2e3c000e160a7b5ed4ab","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names/items"]},
"group#b9aee35695a33edcbc8c637a93bf1abca7407624ae4a764421902f48f410af4e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b9aee35695a33edcbc8c637a93bf1abca7407624ae4a764421902f48f410af4e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args"]},
"group#d12b5de091e49a3d07d8b211e4dae08b1b6f0be448a9a6a1720230116a579989":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d12b5de091e49a3d07d8b211e4dae08b1b6f0be448a9a6a1720230116a579989","st":[30,620,3],"unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/family"]},
"group#0c440d97c08050fa5a1603b664a7d5408ffbc1762116501a793d919d102c4ad1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c440d97c08050fa5a1603b664a7d5408ffbc1762116501a793d919d102c4ad1","st":[30,850,3],"unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/flags"]},
"group#653d73133b5da4ba684fa47ebec9e0b62160110b7097fdf9712210703b79aced":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"653d73133b5da4ba684fa47ebec9e0b62160110b7097fdf9712210703b79aced","st":[29,760,3],"unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/ifindex"]},
"group#ca178e75cbb786e56e3bda927fd0bb2c95140ddec07b76d766a0486125695fd8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca178e75cbb786e56e3bda927fd0bb2c95140ddec07b76d766a0486125695fd8","st":[28,660,3],"unstructured":"yes","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/name"]},
"group#4050ef95d5b345cb4e2165cd330ff9cb54584608003426a85a4f392e777346c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4050ef95d5b345cb4e2165cd330ff9cb54584608003426a85a4f392e777346c6","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns"]},
"group#bcfe3790055bc538b18477c5e1c743a4d0ce2bab9eff14adb205f9010c96152c":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_1","chunk_sha256":"3a9e5cc4450e3278f455172d47c2c9a5dea680ec3f64fe5951ad23f996065dc3","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"bcfe3790055bc538b18477c5e1c743a4d0ce2bab9eff14adb205f9010c96152c","st":[65,860,3],"unstructured":"unresolved","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress"]},
"group#88c8561868d7fc41b2df41ddf62c90e1efa988682422c9148b5549f18aa19e27":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88c8561868d7fc41b2df41ddf62c90e1efa988682422c9148b5549f18aa19e27","st":[31,450,3],"unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address/items","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address/items"]},
"group#615998d91b65bc31c0a4b04fd44219d0e14cb85dd17f31f50e4428de3f9a5db4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"615998d91b65bc31c0a4b04fd44219d0e14cb85dd17f31f50e4428de3f9a5db4","st":[3,930,3],"unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses"]},
"group#88a2d87e0a2651f14c9a2fbb3cbbf8f8ef65fc930718b9685856680076c73ecb":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_3","chunk_sha256":"b3a166f69ede7fe953be7e089811b878eafb69fad83df9730d8c71df8ac3c918","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":400,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"88a2d87e0a2651f14c9a2fbb3cbbf8f8ef65fc930718b9685856680076c73ecb","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses/items"]},
"group#a7555ae3f8596e9a703e20029f4e24531aba0bcd608747a06cfda5583725541e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7555ae3f8596e9a703e20029f4e24531aba0bcd608747a06cfda5583725541e","st":[28,630,3],"unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/canonical"]},
"group#b96a74784e780f6113fc4c45ea98e98dc19bd58616a552b865e1a7c4b533e0b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b96a74784e780f6113fc4c45ea98e98dc19bd58616a552b865e1a7c4b533e0b5","st":[30,870,3],"unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/flags"]},
"group#b14d02b1c1495ee65ff882f9ea39e8fd96a929ae4c2ca4c0fbc8e5161da8aac1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b14d02b1c1495ee65ff882f9ea39e8fd96a929ae4c2ca4c0fbc8e5161da8aac1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve_record#/methods/resolve_record/args"]},
"group#8807bda9d0391c13bcbaa057efddad87bf17027ca12e9cfe413bc793ed84a9f2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8807bda9d0391c13bcbaa057efddad87bf17027ca12e9cfe413bc793ed84a9f2","st":[30,570,3],"unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/class"]},
"group#cd53d7b7c32b652133614a93d7a4a0dcd76c9ada75799220a4c9ed61dc31a605":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd53d7b7c32b652133614a93d7a4a0dcd76c9ada75799220a4c9ed61dc31a605","st":[30,900,3],"unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/flags"]},
"group#70ccc54519ea15b9502d44c09f7407cef711f958a918ffe6492693ca432ad259":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70ccc54519ea15b9502d44c09f7407cef711f958a918ffe6492693ca432ad259","st":[29,760,3],"unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/ifindex"]},
"group#1b94e55b25b62f649bf09f739594204188767368b04db289cce282e81a135b06":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b94e55b25b62f649bf09f739594204188767368b04db289cce282e81a135b06","st":[16,830,3],"unstructured":"yes","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/name"]},
"group#c17299fecd5d8fb6c55b8a1b688c8a20528323dd2944a03f71d143fb7376faa4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c17299fecd5d8fb6c55b8a1b688c8a20528323dd2944a03f71d143fb7376faa4","st":[19,630,3],"unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/record_type"]},
"group#79b3dff639017400dc0e20c340800c09b64f42129144a08eea32dc28d37a08a5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"79b3dff639017400dc0e20c340800c09b64f42129144a08eea32dc28d37a08a5","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns"]},
"group#a81355794960b3a31fdc34835dc85c9a74de46413ae988bf40d3b23c564e7027":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a81355794960b3a31fdc34835dc85c9a74de46413ae988bf40d3b23c564e7027","st":[65,960,3],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord"]},
"group#3d309b330d37920b7d3b5f830d0c0736e9d73ab357367053de40a11d8fdc0c15":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d309b330d37920b7d3b5f830d0c0736e9d73ab357367053de40a11d8fdc0c15","st":[0,480,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data/items"]},
"group#f934c1c24e1975e6895cada9474da503fd67f16842e001d71ec5a26d016155ba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f934c1c24e1975e6895cada9474da503fd67f16842e001d71ec5a26d016155ba","st":[30,890,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/flags"]},
"group#fa604156c599d3629d0db7f6c8579586701e1ce0b8ca7aaed2dc52dfa10dccb4":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_4","chunk_sha256":"e0e6c7b8bd867d865b858575c9371595b450b747f1a70801f16fe46808f264d0","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"fa604156c599d3629d0db7f6c8579586701e1ce0b8ca7aaed2dc52dfa10dccb4","st":[3,850,3],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records"]},
"group#aaaa44012bd2553627a11107e3ea91fdee656efec95571f240e5845426abac07":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"aaaa44012bd2553627a11107e3ea91fdee656efec95571f240e5845426abac07","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records/items"]},
"group#52a3da71e62243690776d0051d1edd628695889cbd6a221a7274e6e1bf54cc36":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52a3da71e62243690776d0051d1edd628695889cbd6a221a7274e6e1bf54cc36","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args"]},
"group#087e0aa99035312a622e493f074baf907f853738dbf6815c8bf2492c705649c1":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"087e0aa99035312a622e493f074baf907f853738dbf6815c8bf2492c705649c1","st":[16,940,3],"unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/domain"]},
"group#0b393090fe68ad06e6dd2b7ad11b6fcff0bda1c0a0dc8a6101a379541732b5fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b393090fe68ad06e6dd2b7ad11b6fcff0bda1c0a0dc8a6101a379541732b5fa","st":[30,520,3],"unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/family"]},
"group#ab0dc3b8f0d75f241abd266596a0c1d0865a0cbfe1fd8e289619c237c04be947":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab0dc3b8f0d75f241abd266596a0c1d0865a0cbfe1fd8e289619c237c04be947","st":[30,890,3],"unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/flags"]},
"group#014e0f26549bcde67c7a37faaf2ea0be18ba329480b02ea390a4f3ee7d263585":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"014e0f26549bcde67c7a37faaf2ea0be18ba329480b02ea390a4f3ee7d263585","st":[29,650,3],"unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/ifindex"]},
"group#5bbc9c49b28dbfa7e831f2ce2c118b06c8c252df41be5a52bd51a89f02b51afc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bbc9c49b28dbfa7e831f2ce2c118b06c8c252df41be5a52bd51a89f02b51afc","st":[66,250,3],"unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/name"]},
"group#e9c001cb936c508ed9668c2087f0e679a43633d85c03517bf7c007542515f1fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9c001cb936c508ed9668c2087f0e679a43633d85c03517bf7c007542515f1fd","st":[19,650,3],"unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/type"]},
"group#eca6d10c4978423905b3462caa7849c29ecebbffadf7fe64f69f4bb2f31e21c4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eca6d10c4978423905b3462caa7849c29ecebbffadf7fe64f69f4bb2f31e21c4","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns"]},
"group#2a9d167a994c66297f5b5bd8931cfa329bdb6715e0d5f336fafebbf3567565d7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a9d167a994c66297f5b5bd8931cfa329bdb6715e0d5f336fafebbf3567565d7","st":[65,960,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord"]},
"group#2d3ef3bbd3f9ab57ff92ccef7c2493f1786b8cfca1454cfd48bc3c2375fd5653":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d3ef3bbd3f9ab57ff92ccef7c2493f1786b8cfca1454cfd48bc3c2375fd5653","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses/items"]},
"group#7de5c57ea48b6030e34c91d41545e427840a405ede1486c83bd96f81acad7f2f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7de5c57ea48b6030e34c91d41545e427840a405ede1486c83bd96f81acad7f2f","st":[16,980,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_domain"]},
"group#7ee0b008a1c2f946b9af88aa85a1465f4bdeee9ca980d8c5466bf417a703b9b9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ee0b008a1c2f946b9af88aa85a1465f4bdeee9ca980d8c5466bf417a703b9b9","st":[28,500,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_name"]},
"group#3cc493761571d9d4e8603daccb13ca60876f697b7f31801bfde858314f6f7d0c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cc493761571d9d4e8603daccb13ca60876f697b7f31801bfde858314f6f7d0c","st":[19,720,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_type"]},
"group#2e2d273bac03088465383925653ec25262b6f676109850c9f82bee0a545cc00f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e2d273bac03088465383925653ec25262b6f676109850c9f82bee0a545cc00f","st":[30,990,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/flags"]},
"group#62ce8ce3ec3a07f8e72101da0dbc8d5d613fc4f2686200936b5be3d7a8908026":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_2","chunk_sha256":"a100c9a98a8a5864e69b92156942781ca3662bf62614a25f26ce7ac3c8c8b344","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"62ce8ce3ec3a07f8e72101da0dbc8d5d613fc4f2686200936b5be3d7a8908026","st":[3,960,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data"]},
"group#364057801078a22e3692e1776be70e503a196579030b8d011f3aed1949dc854f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"364057801078a22e3692e1776be70e503a196579030b8d011f3aed1949dc854f","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data/items"]},
"group#385cb0547bdcae7dc2336eee2999914738e8be1df770d749d9a55e9ecde9a9d4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"385cb0547bdcae7dc2336eee2999914738e8be1df770d749d9a55e9ecde9a9d4","st":[3,980,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data"]},
"group#8fae8cd096d66c5f1d374c7c5acaeb7366092de85a547467a8d7488c211a9f92":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8fae8cd096d66c5f1d374c7c5acaeb7366092de85a547467a8d7488c211a9f92","st":[3,1000,2],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items"]},
"group#f2f3bc3e86c4c3b97b3d550e0b16d6d5ace03160a4f5fe595eebcf306da6a80f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2f3bc3e86c4c3b97b3d550e0b16d6d5ace03160a4f5fe595eebcf306da6a80f","st":[30,930,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items/items"]},
"group#ff233aa8a12e75d098fd7d2ced285e5ce3404a65b817d185c84b29fbdf0c0ec3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ff233aa8a12e75d098fd7d2ced285e5ce3404a65b817d185c84b29fbdf0c0ec3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:revert_link#/methods/revert_link/args"]},
"group#3ee615306163e30df4ae958363c4c3e4e19cc6b5abe8c06888bab8c8837115bb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ee615306163e30df4ae958363c4c3e4e19cc6b5abe8c06888bab8c8837115bb","st":[29,650,3],"unstructured":"no","targets":["method_input:revert_link#/methods/revert_link/args/properties/ifindex"]},
"group#d622d786829be4f82d8fe333712040c2d86fe93d7ec363928d0dbb8aa34cb7f6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d622d786829be4f82d8fe333712040c2d86fe93d7ec363928d0dbb8aa34cb7f6","st":[65,1000,2],"unstructured":"yes","targets":["method_result:revert_link#/methods/revert_link/returns"]},
"group#3a3091ed8d911cc5156b21a78291582a870741bd68b3edf21574d54aed56ad14":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3a3091ed8d911cc5156b21a78291582a870741bd68b3edf21574d54aed56ad14","st":[64,830,3],"unstructured":"yes","targets":["method_result:revert_link#/methods/revert_link/returns/properties/disposition"]},
"group#6d469560cf3fe83f564bf0993893fe96af1e1204c82d18d9be75fcfffa092902":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6d469560cf3fe83f564bf0993893fe96af1e1204c82d18d9be75fcfffa092902","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args"]},
"group#29d2ad80e1b82a24a599cc862cc3b067ac386d824d1a2b1fb8af42c27b9e54fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29d2ad80e1b82a24a599cc862cc3b067ac386d824d1a2b1fb8af42c27b9e54fb","st":[1,1000,3],"unstructured":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/enable"]},
"group#472323bf9045b8cefefa8a677ede98bbbabaab383b9bbf98ff06c8ef8f4a349e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"472323bf9045b8cefefa8a677ede98bbbabaab383b9bbf98ff06c8ef8f4a349e","st":[29,630,3],"unstructured":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/ifindex"]},
"group#c3f96d57e8cd8ff1bef9775c9edd84c286c4a2d36c670bdfcfa959c607511a7f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c3f96d57e8cd8ff1bef9775c9edd84c286c4a2d36c670bdfcfa959c607511a7f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns"]},
"group#2dd9bbcf60aadf9b741d9e94ef1b29eb47d83ef9abbacb2d19add288a49c9960":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2dd9bbcf60aadf9b741d9e94ef1b29eb47d83ef9abbacb2d19add288a49c9960","st":[64,800,3],"unstructured":"yes","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns/properties/disposition"]},
"group#960e65293beba52700667b979b5641dd6d2385c2b5eecae03b052a02f46c28cf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"960e65293beba52700667b979b5641dd6d2385c2b5eecae03b052a02f46c28cf","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args"]},
"group#681fe72e287e776cd9de98a686db4dfded604da8e400763bab782dec8238e855":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"681fe72e287e776cd9de98a686db4dfded604da8e400763bab782dec8238e855","st":[3,840,3],"unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses"]},
"group#8d744d864e72eced36b0a7588f2a10bf4648156009fba91dea6564f960523196":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d744d864e72eced36b0a7588f2a10bf4648156009fba91dea6564f960523196","st":[3,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items"]},
"group#c8cb5183024003ca445b211de51c07b124eadb78d5edc18472f56825a124410d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8cb5183024003ca445b211de51c07b124eadb78d5edc18472f56825a124410d","st":[39,470,3],"unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/0"]},
"group#fb05b08ce612dba2ab76d505646bfdb865554c236cda091a2c07f767a2527426":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fb05b08ce612dba2ab76d505646bfdb865554c236cda091a2c07f767a2527426","st":[3,1000,2],"unstructured":"unresolved","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1"]},
"group#180cbe6a5c8a94148b8b9bcc0cebdbba884656a51d57f512dfd7f22bbba01ca9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"180cbe6a5c8a94148b8b9bcc0cebdbba884656a51d57f512dfd7f22bbba01ca9","st":[30,460,3],"unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1/items"]},
"group#37a1305a9141a81ed7c6f17ed188bf77226159f98557f9cd1af78eac1bcce8a5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37a1305a9141a81ed7c6f17ed188bf77226159f98557f9cd1af78eac1bcce8a5","st":[29,720,3],"unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/ifindex"]},
"group#880992a31cc3d0154a269e01a66ebadbe707377daf8774f1e77486808ed1b093":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"880992a31cc3d0154a269e01a66ebadbe707377daf8774f1e77486808ed1b093","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dns#/methods/set_link_dns/returns"]},
"group#7cedcac6ba3b94069738a08de604d9c4806f5a0a430b6773f2d7611d61d1d5ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7cedcac6ba3b94069738a08de604d9c4806f5a0a430b6773f2d7611d61d1d5ae","st":[64,840,3],"unstructured":"yes","targets":["method_result:set_link_dns#/methods/set_link_dns/returns/properties/disposition"]},
"group#aaf54d91977531cf815c40ac76e6ab3ac92d9168373020363b31b5e901bf5234":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"aaf54d91977531cf815c40ac76e6ab3ac92d9168373020363b31b5e901bf5234","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args"]},
"group#94cc7d7505fa699de6cccf1db4dc1d252a6dd54181a13775bb51cccaf57fe5b1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94cc7d7505fa699de6cccf1db4dc1d252a6dd54181a13775bb51cccaf57fe5b1","st":[3,890,3],"unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses"]},
"group#d2d0f547687798f9dea6572f265e922f1bf8bb54ac250b559777a060c72e1ea3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d2d0f547687798f9dea6572f265e922f1bf8bb54ac250b559777a060c72e1ea3","st":[3,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items"]},
"group#db990651714a19817e7d6939f1a8e3b5d66ab1b2f433ce0f659be543ce63ba46":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db990651714a19817e7d6939f1a8e3b5d66ab1b2f433ce0f659be543ce63ba46","st":[30,540,3],"unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/0"]},
"group#1025b8fe9f7c9035a4c3c06b62e9b6ed9ad3d6ef89f8ecd86b30bc172f16b82e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1025b8fe9f7c9035a4c3c06b62e9b6ed9ad3d6ef89f8ecd86b30bc172f16b82e","st":[3,1000,2],"unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1"]},
"group#384f0c6e9b364c100d1cacc72b0653b6a94c9291631c9f2dca52ee008f8c57e3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"384f0c6e9b364c100d1cacc72b0653b6a94c9291631c9f2dca52ee008f8c57e3","st":[31,480,3],"unstructured":"no","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1/items"]},
"group#dee99906911c3ecf0d2f93611b38c5c8bcfb2ff19554fbfcc413994134e1d6a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dee99906911c3ecf0d2f93611b38c5c8bcfb2ff19554fbfcc413994134e1d6a4","st":[39,670,3],"unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/2"]},
"group#dc095e5387fde064315116104c2efa099b7745ed9266d2e0d95fac0cb62bd52f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc095e5387fde064315116104c2efa099b7745ed9266d2e0d95fac0cb62bd52f","st":[66,340,3],"unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/3"]},
"group#22096c62f6c5477e5695e76509e0a7cb62f866476731d6e3020fbc7c4b109516":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"22096c62f6c5477e5695e76509e0a7cb62f866476731d6e3020fbc7c4b109516","st":[29,830,3],"unstructured":"no","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/ifindex"]},
"group#569e0aa5089516fda0414600c0bc4d40328daa936572fb5cdb390f026a05fa6f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"569e0aa5089516fda0414600c0bc4d40328daa936572fb5cdb390f026a05fa6f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns"]},
"group#193109b2be6091636372e53c6d1f2112b88e8a40f6a1fe199b5f96ac682aa61a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"193109b2be6091636372e53c6d1f2112b88e8a40f6a1fe199b5f96ac682aa61a","st":[64,830,3],"unstructured":"yes","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns/properties/disposition"]},
"group#d687e29f3d309c4bf27fcb89e2a10487cc00765c7571a429384883464e90e44e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d687e29f3d309c4bf27fcb89e2a10487cc00765c7571a429384883464e90e44e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args"]},
"group#acc0ebd63cc9ea0e78af8af6c2ddc8ca4cf1b04e856b1d118fdc15790dcc907e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acc0ebd63cc9ea0e78af8af6c2ddc8ca4cf1b04e856b1d118fdc15790dcc907e","st":[29,850,3],"unstructured":"no","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/ifindex"]},
"group#4dc3002af613ff615b8e08daf03c943b4992fb477d0b409e5202bfb86e34ce8c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dc3002af613ff615b8e08daf03c943b4992fb477d0b409e5202bfb86e34ce8c","st":[19,490,3],"unstructured":"yes","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/mode"]},
"group#c11bc0f44cb6a3ed4d0766782179871762f603e6896d8d923557e8148713fd4c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c11bc0f44cb6a3ed4d0766782179871762f603e6896d8d923557e8148713fd4c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns"]},
"group#7c323e551aefca577a31015ad3b84a499c24fd1e303faea98daeda21b5e5749a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7c323e551aefca577a31015ad3b84a499c24fd1e303faea98daeda21b5e5749a","st":[64,840,3],"unstructured":"yes","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns/properties/disposition"]},
"group#097f91e797c7716334f506426bddae7bb046497bb52696dbf84bc58da5d2ef6f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"097f91e797c7716334f506426bddae7bb046497bb52696dbf84bc58da5d2ef6f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args"]},
"group#ea6f3f7658fb2974533a0f3edfb70f3e6296b669ecd3cf5dcfa3f216a2f31ed4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea6f3f7658fb2974533a0f3edfb70f3e6296b669ecd3cf5dcfa3f216a2f31ed4","st":[29,830,3],"unstructured":"no","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/ifindex"]},
"group#25cdcc9335c9ccb4bd765696667ccf2bca96a5d09323eae65952d79b3710dc37":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25cdcc9335c9ccb4bd765696667ccf2bca96a5d09323eae65952d79b3710dc37","st":[19,570,3],"unstructured":"yes","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/mode"]},
"group#705a64817a93bdffa74b0374fd8f7fe989b1859d58d27ce14bd7b6b8c8eef569":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"705a64817a93bdffa74b0374fd8f7fe989b1859d58d27ce14bd7b6b8c8eef569","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns"]},
"group#cc655dc104c14a169a90e45ff4063c6c9cd46c80f624962bc72a78218c9b2164":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cc655dc104c14a169a90e45ff4063c6c9cd46c80f624962bc72a78218c9b2164","st":[64,860,3],"unstructured":"yes","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns/properties/disposition"]},
"group#7003e694abfdc063a44907c31cc06e44492b53a1cb7e42986c0d6ee27dfc7012":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7003e694abfdc063a44907c31cc06e44492b53a1cb7e42986c0d6ee27dfc7012","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args"]},
"group#9f70811707e7143d06dde4a32538957a399e451caf8e126f45ed14f898e8ebb4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f70811707e7143d06dde4a32538957a399e451caf8e126f45ed14f898e8ebb4","st":[29,760,3],"unstructured":"unresolved","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/ifindex"]},
"group#035af3acb26d6debfaaea7995837d392bb56fd11cf865a81f3065d32c4cd0efd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"035af3acb26d6debfaaea7995837d392bb56fd11cf865a81f3065d32c4cd0efd","st":[3,820,3],"unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names"]},
"group#231aeed6b2fbb483a50c75ccf6562debc84010347df5133493ade023ce1d2817":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"231aeed6b2fbb483a50c75ccf6562debc84010347df5133493ade023ce1d2817","st":[16,670,3],"unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names/items"]},
"group#5de6771789ebd58b6a865d3871fd928a04f50caad008db44511e05c9d041aaaa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5de6771789ebd58b6a865d3871fd928a04f50caad008db44511e05c9d041aaaa","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns"]},
"group#3e1083edd2f079d20b67d4ef94cbd324e609ca0a0d15588a19a222126d5b52e9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3e1083edd2f079d20b67d4ef94cbd324e609ca0a0d15588a19a222126d5b52e9","st":[64,870,3],"unstructured":"yes","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns/properties/disposition"]},
"group#90beae8399c90c91261b2b81da3a3178fd773dfd69920f443746d5d508633e34":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"90beae8399c90c91261b2b81da3a3178fd773dfd69920f443746d5d508633e34","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args"]},
"group#057281965a842c116b548c9470c3f8911d1d2256e47769b15548382e4726c3e7":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_2","chunk_sha256":"60bbb04aa0d148a51e18dbf2d548313433eced3234dcd52eaf3276959e6b40d3","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":670,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"057281965a842c116b548c9470c3f8911d1d2256e47769b15548382e4726c3e7","st":[3,870,3],"unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains"]},
"group#1b51c1fe272754d559610e0c229e299a91d28054bedfc2eaf818bda4dfb53b63":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b51c1fe272754d559610e0c229e299a91d28054bedfc2eaf818bda4dfb53b63","st":[3,1000,2],"unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items"]},
"group#30f35368712187821efe56faef69d424722bbdc1fd3b878b3c9eb2d925bd88fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30f35368712187821efe56faef69d424722bbdc1fd3b878b3c9eb2d925bd88fa","st":[16,750,3],"unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/0"]},
"group#0a987da301b52cae5958fb3ad89e25062bf4f21685e848c4ba3a1de20f296b35":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_2513","chunk_sha256":"5f3066b3d0a93a320aa357bc066103b7fe8568218003458261a720045382bc5c","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0a987da301b52cae5958fb3ad89e25062bf4f21685e848c4ba3a1de20f296b35","st":[1,960,3],"unstructured":"no","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/1"]},
"group#292a907e20dbba10c88e93fbcea4374e4313d10dbf2149f9f676fc49e9b3a379":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"292a907e20dbba10c88e93fbcea4374e4313d10dbf2149f9f676fc49e9b3a379","st":[29,750,3],"unstructured":"unresolved","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/ifindex"]},
"group#5e952955c74b5858704cf2fbe7c34c688cbf92a473137164ebd1a3d0a3a8ffef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5e952955c74b5858704cf2fbe7c34c688cbf92a473137164ebd1a3d0a3a8ffef","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_domains#/methods/set_link_domains/returns"]},
"group#4ccc30161ea1c89d2919e216ae05b3d8510b4775a0933db87690e9dc7f9bcde8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4ccc30161ea1c89d2919e216ae05b3d8510b4775a0933db87690e9dc7f9bcde8","st":[64,860,3],"unstructured":"yes","targets":["method_result:set_link_domains#/methods/set_link_domains/returns/properties/disposition"]},
"group#7477aff8136cc80a935b30d5798ef1f0a4f5eb3495c7a9d69f5086ed63e9f52f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7477aff8136cc80a935b30d5798ef1f0a4f5eb3495c7a9d69f5086ed63e9f52f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args"]},
"group#d5454d7cc6520391ed94f6b170ed98974ce88476798da9c07f349760f32ff28b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5454d7cc6520391ed94f6b170ed98974ce88476798da9c07f349760f32ff28b","st":[29,790,3],"unstructured":"no","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/ifindex"]},
"group#7d5b3be9b876dca7c7c3b9e65b765619463991999b9c905d099261e6a2858514":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7d5b3be9b876dca7c7c3b9e65b765619463991999b9c905d099261e6a2858514","st":[19,490,3],"unstructured":"yes","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/mode"]},
"group#2f1bcb97ae9a6ab52ad4bb25e4d15791408cd52a9c2ffecaf60051220049fa96":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2f1bcb97ae9a6ab52ad4bb25e4d15791408cd52a9c2ffecaf60051220049fa96","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns"]},
"group#4e3b16dd5e3b60151b30000e9627580dff3f9f9fce0a5e0b9f06fb8790c0aa6d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4e3b16dd5e3b60151b30000e9627580dff3f9f9fce0a5e0b9f06fb8790c0aa6d","st":[64,830,3],"unstructured":"yes","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns/properties/disposition"]},
"group#e84cad89c2ddbaf4d6d950fbd9daaa265bb249bfc475d916edc8b19affa2d676":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e84cad89c2ddbaf4d6d950fbd9daaa265bb249bfc475d916edc8b19affa2d676","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args"]},
"group#765c596ee5fc2003482e5c68c6f4675b6205ef0b1ec9303ae8e1aaaced371593":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"765c596ee5fc2003482e5c68c6f4675b6205ef0b1ec9303ae8e1aaaced371593","st":[29,830,3],"unstructured":"no","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/ifindex"]},
"group#f60e06c6214b49d59f4bf0614a3a0ae0b47373e10c4f8196a354a56d154e6513":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f60e06c6214b49d59f4bf0614a3a0ae0b47373e10c4f8196a354a56d154e6513","st":[19,490,3],"unstructured":"yes","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/mode"]},
"group#2b5bf0428e2ac2d26556e5e74ba3daa6f14df466a5622584552623ed81eddf9f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2b5bf0428e2ac2d26556e5e74ba3daa6f14df466a5622584552623ed81eddf9f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns"]},
"group#1121edd1ff121de93c9ee749e52799dbe46d5ed1e6f988ef5cfd956bd97d9160":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1121edd1ff121de93c9ee749e52799dbe46d5ed1e6f988ef5cfd956bd97d9160","st":[64,820,3],"unstructured":"yes","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns/properties/disposition"]},
"group#3bd6d07d371ee6e3984240a9708ddcda96b689ceb67c2070a4ae7b66ceee8fad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3bd6d07d371ee6e3984240a9708ddcda96b689ceb67c2070a4ae7b66ceee8fad","st":[65,1000,2],"unstructured":"yes","targets":["method_input:unregister_service#/methods/unregister_service/args"]},
"group#bef35ed303dee353e4909aa20c1f313f5d02a8dff52cffaa9a591ae2c01371cf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bef35ed303dee353e4909aa20c1f313f5d02a8dff52cffaa9a591ae2c01371cf","st":[57,360,3],"unstructured":"yes","targets":["method_input:unregister_service#/methods/unregister_service/args/properties/service_path"]},
"group#50a87da85fc66a76a9d11354c12e5976dfc61c03734b40d325a7e1f4361598cb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"50a87da85fc66a76a9d11354c12e5976dfc61c03734b40d325a7e1f4361598cb","st":[65,1000,2],"unstructured":"yes","targets":["method_result:unregister_service#/methods/unregister_service/returns"]},
"group#0c82dcc45d5e82beca0d0b0d21f9a12e513caf61b72b4205c1d64310d7657ae6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0c82dcc45d5e82beca0d0b0d21f9a12e513caf61b72b4205c1d64310d7657ae6","st":[64,840,3],"unstructured":"yes","targets":["method_result:unregister_service#/methods/unregister_service/returns/properties/disposition"]}
}"####,
    }
}
// End source-owned Jev field context.
