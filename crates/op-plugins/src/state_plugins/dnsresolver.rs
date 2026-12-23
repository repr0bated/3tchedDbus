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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10378f7f3a2d6052abc65aefe5500d6b9bdc42d246f70270036c73bdebbf6a7e","unstructured":"no"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9b8af24e05e17a13c30d8b2b09ddd20fb51a42ce306d885a02bc871579a0267","unstructured":"no"} */ pub family: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b59c97eea50c163e0f7ca3df80d02d0d07fb67d0b2de319a2231e7d39472ed88","unstructured":"yes"} */ pub address: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsName {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62e87c0b3595f40eb1d75fcf482033d206c66a1a371b242beb4337ba0686b970","unstructured":"no"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6164e1451c21f4f3592109446e671145f4c79df72b6bd78ff00c98d117f8f26","unstructured":"yes"} */ pub name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8310977b6e04c513028ffaf194cbcaa89315cec58088f98bf9105ffb50281295","unstructured":"no"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4fe9c296b7e528a6ed8b96490765491b9d258d37207dc6da2e488cc32aa1082","unstructured":"no"} */ pub class: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"470aaa3781a2d7a4245810ba496ae65903c920388c55d5c8e2615e3850824003","unstructured":"no"} */ pub record_type: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ee558bfc7220667755fb61a333b8706f58221cd962afecf9e6e698b7a460e6f1","unstructured":"yes"} */ pub data: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsServiceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aeb84d5fd1bede2e3178402d3cadd5e3331fe31b1c882ba9f1662387e30da501","unstructured":"no"} */ pub priority: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15242e968a39ad978bd0ed83ef0c435f87aa481d70fa83720a21ad79c4839634","unstructured":"no"} */ pub weight: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d564010f28d1df2d969b9d93a1655e78e8514e99dcdcb2088cdde22aeca5de6f","unstructured":"no"} */ pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"46613789a96dcbb9b702ac43a9491fc76e93b3dfbe85b5c70d98e3f336e786cd","unstructured":"yes"} */ pub hostname: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2e5bc9ebcd5fc08f499408c0067fe73251a238686afe13c00b673d4c29f5ace7","unstructured":"yes"} */ pub addresses: Vec<DnsAddress>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e5fd3777728a5235deb4f09ee2aa91ac8f5a71696fa0fe7bcd333fc1fa746f3","unstructured":"yes"} */ pub canonical: String,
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
"group#10378f7f3a2d6052abc65aefe5500d6b9bdc42d246f70270036c73bdebbf6a7e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10378f7f3a2d6052abc65aefe5500d6b9bdc42d246f70270036c73bdebbf6a7e","unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/ifindex","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/ifindex"]},
"group#d9b8af24e05e17a13c30d8b2b09ddd20fb51a42ce306d885a02bc871579a0267":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9b8af24e05e17a13c30d8b2b09ddd20fb51a42ce306d885a02bc871579a0267","unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/family","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/family"]},
"group#b59c97eea50c163e0f7ca3df80d02d0d07fb67d0b2de319a2231e7d39472ed88":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b59c97eea50c163e0f7ca3df80d02d0d07fb67d0b2de319a2231e7d39472ed88","unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address"]},
"group#62e87c0b3595f40eb1d75fcf482033d206c66a1a371b242beb4337ba0686b970":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62e87c0b3595f40eb1d75fcf482033d206c66a1a371b242beb4337ba0686b970","unstructured":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/ifindex"]},
"group#c6164e1451c21f4f3592109446e671145f4c79df72b6bd78ff00c98d117f8f26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6164e1451c21f4f3592109446e671145f4c79df72b6bd78ff00c98d117f8f26","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/name"]},
"group#8310977b6e04c513028ffaf194cbcaa89315cec58088f98bf9105ffb50281295":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8310977b6e04c513028ffaf194cbcaa89315cec58088f98bf9105ffb50281295","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/ifindex"]},
"group#c4fe9c296b7e528a6ed8b96490765491b9d258d37207dc6da2e488cc32aa1082":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4fe9c296b7e528a6ed8b96490765491b9d258d37207dc6da2e488cc32aa1082","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/class"]},
"group#470aaa3781a2d7a4245810ba496ae65903c920388c55d5c8e2615e3850824003":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"470aaa3781a2d7a4245810ba496ae65903c920388c55d5c8e2615e3850824003","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/record_type"]},
"group#ee558bfc7220667755fb61a333b8706f58221cd962afecf9e6e698b7a460e6f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ee558bfc7220667755fb61a333b8706f58221cd962afecf9e6e698b7a460e6f1","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data"]},
"group#aeb84d5fd1bede2e3178402d3cadd5e3331fe31b1c882ba9f1662387e30da501":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aeb84d5fd1bede2e3178402d3cadd5e3331fe31b1c882ba9f1662387e30da501","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/priority"]},
"group#15242e968a39ad978bd0ed83ef0c435f87aa481d70fa83720a21ad79c4839634":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15242e968a39ad978bd0ed83ef0c435f87aa481d70fa83720a21ad79c4839634","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/weight"]},
"group#d564010f28d1df2d969b9d93a1655e78e8514e99dcdcb2088cdde22aeca5de6f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d564010f28d1df2d969b9d93a1655e78e8514e99dcdcb2088cdde22aeca5de6f","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/port"]},
"group#46613789a96dcbb9b702ac43a9491fc76e93b3dfbe85b5c70d98e3f336e786cd":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"46613789a96dcbb9b702ac43a9491fc76e93b3dfbe85b5c70d98e3f336e786cd","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/hostname"]},
"group#2e5bc9ebcd5fc08f499408c0067fe73251a238686afe13c00b673d4c29f5ace7":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2e5bc9ebcd5fc08f499408c0067fe73251a238686afe13c00b673d4c29f5ace7","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses"]},
"group#7e5fd3777728a5235deb4f09ee2aa91ac8f5a71696fa0fe7bcd333fc1fa746f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e5fd3777728a5235deb4f09ee2aa91ac8f5a71696fa0fe7bcd333fc1fa746f3","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/canonical"]},
"group#2c198b29f2cdec92d30e9e650870df02e308932ff8108b50a874a7bb600c816a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c198b29f2cdec92d30e9e650870df02e308932ff8108b50a874a7bb600c816a","unstructured":"no","targets":["state#/fields/version"]},
"group#9c794653fe43e71ad7f5e84321d856ce200952ef643d0de3118c9fe96a943763":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9c794653fe43e71ad7f5e84321d856ce200952ef643d0de3118c9fe96a943763","unstructured":"yes","targets":["state#/fields/items"]},
"group#873a5bfb3baaeafda8727b9b24253cdcf63c930f2582184e7378394cc407496e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"873a5bfb3baaeafda8727b9b24253cdcf63c930f2582184e7378394cc407496e","unstructured":"yes","targets":["state#/fields/items/field_type/array"]},
"group#61cd95125707e38f08713b203311ba8c246ff27e63164672810e5b21552a19f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61cd95125707e38f08713b203311ba8c246ff27e63164672810e5b21552a19f0","unstructured":"yes","targets":["method_input:flush_caches#/methods/flush_caches/args"]},
"group#23d3f81af044a1ac1b41e50486478a8145e315cecc7a273fe9e0cf632bf5f4a8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"23d3f81af044a1ac1b41e50486478a8145e315cecc7a273fe9e0cf632bf5f4a8","unstructured":"yes","targets":["method_result:flush_caches#/methods/flush_caches/returns"]},
"group#8b771880f4e68539fa3a4d365886b0807407457cfcfd5d429ffeb09a60e0e6b2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8b771880f4e68539fa3a4d365886b0807407457cfcfd5d429ffeb09a60e0e6b2","unstructured":"yes","targets":["method_result:flush_caches#/methods/flush_caches/returns/properties/disposition"]},
"group#cea6749fae56ae48039f5acc0311ea4e39f0471572775ad6b16ef2978238ca4b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cea6749fae56ae48039f5acc0311ea4e39f0471572775ad6b16ef2978238ca4b","unstructured":"yes","targets":["method_input:get_link#/methods/get_link/args"]},
"group#82e4912fffb88f7d05a797c199ce30d106946577bc507d5c654af8611de0c203":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82e4912fffb88f7d05a797c199ce30d106946577bc507d5c654af8611de0c203","unstructured":"no","targets":["method_input:get_link#/methods/get_link/args/properties/ifindex"]},
"group#8a076d81eb224278290c217ac50adc2db65034a1faeceab664cb38b55268e68c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a076d81eb224278290c217ac50adc2db65034a1faeceab664cb38b55268e68c","unstructured":"yes","targets":["method_result:get_link#/methods/get_link/returns"]},
"group#02b68a4fa1e1ef84167536b17f551e3d4001b555e1da7fb9063abdf5b9b92d3d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02b68a4fa1e1ef84167536b17f551e3d4001b555e1da7fb9063abdf5b9b92d3d","unstructured":"yes","targets":["method_result:get_link#/methods/get_link/returns/properties/path"]},
"group#b8553c782d7cd25cddcaaefb7fc3a65046d4b82c49e15b0516f0dc1256f775ab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b8553c782d7cd25cddcaaefb7fc3a65046d4b82c49e15b0516f0dc1256f775ab","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args"]},
"group#e1f941e2238fcdf04a3261847921c85c8eb1184224f62178131e241ec0aac5e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e1f941e2238fcdf04a3261847921c85c8eb1184224f62178131e241ec0aac5e7","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/id"]},
"group#a99e859f1d8ca42155f7d47e1447f938324f017cb6b1d56e8565224a7ca2bc2b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a99e859f1d8ca42155f7d47e1447f938324f017cb6b1d56e8565224a7ca2bc2b","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/name_template"]},
"group#a742926fd6be6e2ad2195ed25dfca24ff24d8656775a39df32354673a13384b7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a742926fd6be6e2ad2195ed25dfca24ff24d8656775a39df32354673a13384b7","unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/port"]},
"group#fd2d73e88d3a13cb40aa11c2cdb2214643ec670bc9f01a64d9bf3b747b2e20c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fd2d73e88d3a13cb40aa11c2cdb2214643ec670bc9f01a64d9bf3b747b2e20c0","unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/priority"]},
"group#1fa01eb21d4ad3fb6e69857567f7c0f85cdb3f4e2c95d698a3463e0cfc1c7229":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[30,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fa01eb21d4ad3fb6e69857567f7c0f85cdb3f4e2c95d698a3463e0cfc1c7229","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/txt"]},
"group#15a2666e8e14ba1ab560a569fbc79a8e6dd9267254d4070f9e52fec70bc557b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"15a2666e8e14ba1ab560a569fbc79a8e6dd9267254d4070f9e52fec70bc557b7","unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items"]},
"group#2bd2b8dcddb6568a7ebe2c3068290a1a7a561ca101ffd61a75e3c51274431e91":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2bd2b8dcddb6568a7ebe2c3068290a1a7a561ca101ffd61a75e3c51274431e91","unstructured":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties"]},
"group#539eec2493e8f896daa7be2d4271ba548aa64f1f9a7bd8a8edd1ff6c6adea5c7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"539eec2493e8f896daa7be2d4271ba548aa64f1f9a7bd8a8edd1ff6c6adea5c7","unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties/items"]},
"group#bd50cab86566f3f623d4195c3c1f82bf3360570d5fe62dc822c3d3f7ec3e6cfa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd50cab86566f3f623d4195c3c1f82bf3360570d5fe62dc822c3d3f7ec3e6cfa","unstructured":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/type_"]},
"group#20fe5db829a8a6eea88186c46de8b52deda7847c833939fe71b493ea47aeb1f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20fe5db829a8a6eea88186c46de8b52deda7847c833939fe71b493ea47aeb1f1","unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/weight"]},
"group#5bb4002bd1d1190612d9d804adaac68598f99c7a25af1ce3c7bd594a8ff13668":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5bb4002bd1d1190612d9d804adaac68598f99c7a25af1ce3c7bd594a8ff13668","unstructured":"yes","targets":["method_result:register_service#/methods/register_service/returns"]},
"group#eb3b2f3668d2e41d2534c7259c0109511c09b4f62b8c8fd1b5c23947ad8b9617":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb3b2f3668d2e41d2534c7259c0109511c09b4f62b8c8fd1b5c23947ad8b9617","unstructured":"yes","targets":["method_result:register_service#/methods/register_service/returns/properties/service_path"]},
"group#c79c315190b95de4c5c4d0a05962dd545743cb82c46f617f0ae8de5ca3361646":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c79c315190b95de4c5c4d0a05962dd545743cb82c46f617f0ae8de5ca3361646","unstructured":"yes","targets":["method_input:reset_server_features#/methods/reset_server_features/args"]},
"group#b8b918907752cabe5a7ec31071fff534ea7b93ad025f02e7fcdb4a0aa915781b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b8b918907752cabe5a7ec31071fff534ea7b93ad025f02e7fcdb4a0aa915781b","unstructured":"yes","targets":["method_result:reset_server_features#/methods/reset_server_features/returns"]},
"group#46b2836f9265191d96ffbd74fa3aa9d901f21d9672a0378effaa7c89535da296":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"46b2836f9265191d96ffbd74fa3aa9d901f21d9672a0378effaa7c89535da296","unstructured":"yes","targets":["method_result:reset_server_features#/methods/reset_server_features/returns/properties/disposition"]},
"group#c0c81311e241b6482824fffa4fd254138b8b8c3ed5aa70f1adb84e6e10577572":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c0c81311e241b6482824fffa4fd254138b8b8c3ed5aa70f1adb84e6e10577572","unstructured":"yes","targets":["method_input:reset_statistics#/methods/reset_statistics/args"]},
"group#6cf3a55c3f35753268c1abb380fd31173cbd73d1579cf1f17d8f8c71ebf543fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6cf3a55c3f35753268c1abb380fd31173cbd73d1579cf1f17d8f8c71ebf543fa","unstructured":"yes","targets":["method_result:reset_statistics#/methods/reset_statistics/returns"]},
"group#fd52bc40d06706096ea803874bf6cbc7762a7b2da97b7bc5b1ce001dcbdb1263":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fd52bc40d06706096ea803874bf6cbc7762a7b2da97b7bc5b1ce001dcbdb1263","unstructured":"yes","targets":["method_result:reset_statistics#/methods/reset_statistics/returns/properties/disposition"]},
"group#c4a43ecaa33635e80037231f4d4265937dfd4fc16a9a5a30ae00e5e20866da3a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4a43ecaa33635e80037231f4d4265937dfd4fc16a9a5a30ae00e5e20866da3a","unstructured":"yes","targets":["method_input:resolve_address#/methods/resolve_address/args"]},
"group#cd3035dbb7035ae82f6c5cbca2bf186cee301d2f532b95c8d9f44bb4e230a27c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd3035dbb7035ae82f6c5cbca2bf186cee301d2f532b95c8d9f44bb4e230a27c","unstructured":"yes","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address"]},
"group#caecf8b9187b92e6c09a1f8adc073c8bb0ffe1df57b271fef4673317fb849877":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,1000],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"caecf8b9187b92e6c09a1f8adc073c8bb0ffe1df57b271fef4673317fb849877","unstructured":"unresolved","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address/items"]},
"group#e9ae52574ca49df7b1cbbea6a4b09ca51e4c3720e1881df476eb51010bed652d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9ae52574ca49df7b1cbbea6a4b09ca51e4c3720e1881df476eb51010bed652d","unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/family"]},
"group#c533db76d0b0b85d3529e89528a8accbee14031731b5ffc9c932e6418491ee15":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c533db76d0b0b85d3529e89528a8accbee14031731b5ffc9c932e6418491ee15","unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/flags"]},
"group#4fda94d80697e92f05a1291640ded664ace9101f5fb912f11ef929ffe25409c3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fda94d80697e92f05a1291640ded664ace9101f5fb912f11ef929ffe25409c3","unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/ifindex"]},
"group#032972179864b557c7bac33928ba1c7af11fd3ad6abba8ced1d39b4ffdc423d7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"032972179864b557c7bac33928ba1c7af11fd3ad6abba8ced1d39b4ffdc423d7","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns"]},
"group#f5bb1d5944d706f983feaf9d27c8651d8b74d8e1b66b5bfb6358ade6434845d4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f5bb1d5944d706f983feaf9d27c8651d8b74d8e1b66b5bfb6358ade6434845d4","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName"]},
"group#53d12a1081ef24851b91a57142453702f21e1bd0015dae4141c59adf23e39ab8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53d12a1081ef24851b91a57142453702f21e1bd0015dae4141c59adf23e39ab8","unstructured":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/flags"]},
"group#41ec766f62820cde1e2611fd14907336c1a6324e1035274acebb59e35614c7ff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41ec766f62820cde1e2611fd14907336c1a6324e1035274acebb59e35614c7ff","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names"]},
"group#712c396dba6d633fe0c3bfd51e55772819741bba23fb19409d969f2987384e3e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"712c396dba6d633fe0c3bfd51e55772819741bba23fb19409d969f2987384e3e","unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names/items"]},
"group#678f3d0ab78654383af894fef6c4fbd93b7f38dae5b7056171c3556a59c95eab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"678f3d0ab78654383af894fef6c4fbd93b7f38dae5b7056171c3556a59c95eab","unstructured":"yes","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args"]},
"group#e97a9c79708255f46614a9d20f7c83a2ff65c97f597a26bb9d31f87e2afc4dbe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e97a9c79708255f46614a9d20f7c83a2ff65c97f597a26bb9d31f87e2afc4dbe","unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/family"]},
"group#aec793ad5c5ce3b4a8e0d527e398893063bd4c2102a9ee35d06917d38a9789f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aec793ad5c5ce3b4a8e0d527e398893063bd4c2102a9ee35d06917d38a9789f0","unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/flags"]},
"group#4a9072c6c6ecc2df62ecdc7ff982fe92d9cc9ad5193f36e568309ce2aad674f9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a9072c6c6ecc2df62ecdc7ff982fe92d9cc9ad5193f36e568309ce2aad674f9","unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/ifindex"]},
"group#04ebdec1968a3422a1323a1054169da97c7ea95fd212bec12e0e3fe690effa74":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04ebdec1968a3422a1323a1054169da97c7ea95fd212bec12e0e3fe690effa74","unstructured":"yes","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/name"]},
"group#ab76138358a54099b400f60cb8da9efbae3a5c11c5192cf6c6ba44f34c980a73":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ab76138358a54099b400f60cb8da9efbae3a5c11c5192cf6c6ba44f34c980a73","unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns"]},
"group#c01036b3664ff97f00a650af5bf3df476a5e55aee856e19e0c8b89717bc2cd6a":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_1","chunk_sha256":"3a9e5cc4450e3278f455172d47c2c9a5dea680ec3f64fe5951ad23f996065dc3","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"c01036b3664ff97f00a650af5bf3df476a5e55aee856e19e0c8b89717bc2cd6a","unstructured":"unresolved","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress"]},
"group#95a32adfcbff94933e16464f8fa95107d4ea8a0b973efa6486b6016c1ad41b76":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95a32adfcbff94933e16464f8fa95107d4ea8a0b973efa6486b6016c1ad41b76","unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address/items","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address/items"]},
"group#470ea5fea7d08b01de4cf409cfdac72474b4e621f0359d30a242e8d37c5de921":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"470ea5fea7d08b01de4cf409cfdac72474b4e621f0359d30a242e8d37c5de921","unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses"]},
"group#81aa6e1de532010f843b413184b43dd6f63d65fbf4c5683211d3205f868c1b9f":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_3","chunk_sha256":"b3a166f69ede7fe953be7e089811b878eafb69fad83df9730d8c71df8ac3c918","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":400,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"81aa6e1de532010f843b413184b43dd6f63d65fbf4c5683211d3205f868c1b9f","unstructured":"unresolved","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses/items"]},
"group#d289c023e02534f4a517504d7ba21d38f040b562e3fb627ed48dc9d63578a9c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d289c023e02534f4a517504d7ba21d38f040b562e3fb627ed48dc9d63578a9c0","unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/canonical"]},
"group#61670ecf97c1589fdcc211f9e3dfe704b85ad44eac04364dabc9265c352590e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61670ecf97c1589fdcc211f9e3dfe704b85ad44eac04364dabc9265c352590e0","unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/flags"]},
"group#2aaec66b155bbabf5ca48254e4b7e39a3b6e4ec2f218408680e7e04c5e7bc949":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2aaec66b155bbabf5ca48254e4b7e39a3b6e4ec2f218408680e7e04c5e7bc949","unstructured":"yes","targets":["method_input:resolve_record#/methods/resolve_record/args"]},
"group#35e0fc3e26e1d9efe3c2c3a0d11722a21da5d04fe1833dc3d37cb8d2ed97542e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35e0fc3e26e1d9efe3c2c3a0d11722a21da5d04fe1833dc3d37cb8d2ed97542e","unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/class"]},
"group#a52a890c66fa257a78b428f7179c2ed39b2772f51c37ad71793c7e8228a40c0d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a52a890c66fa257a78b428f7179c2ed39b2772f51c37ad71793c7e8228a40c0d","unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/flags"]},
"group#5355daa1b918c5486c7230b6dcee13f6c8a29c0b2a093e4daa86dc7f3fca4068":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5355daa1b918c5486c7230b6dcee13f6c8a29c0b2a093e4daa86dc7f3fca4068","unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/ifindex"]},
"group#4841e54261c8741fab3106e686767e76593aeb289bb1d351233eccbdfcbfc2c9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4841e54261c8741fab3106e686767e76593aeb289bb1d351233eccbdfcbfc2c9","unstructured":"yes","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/name"]},
"group#35b575632f0441c4e90f1ff99f94ee8a49627d6014b747db4507cdd39dfa9a40":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35b575632f0441c4e90f1ff99f94ee8a49627d6014b747db4507cdd39dfa9a40","unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/record_type"]},
"group#5a83c1af4bc275fe5b2553b7f28f703692a6c9ef925ce3bd6710ae44ccbf5cd2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5a83c1af4bc275fe5b2553b7f28f703692a6c9ef925ce3bd6710ae44ccbf5cd2","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns"]},
"group#8a0f6635d003670d6773f01133a98c2e2d0b17989854695adea6ea1a2961ff19":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a0f6635d003670d6773f01133a98c2e2d0b17989854695adea6ea1a2961ff19","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord"]},
"group#2f0d239db422066240c6ddb9b0b53f33d6ddd3d50d1692fa87ce559225289f3a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f0d239db422066240c6ddb9b0b53f33d6ddd3d50d1692fa87ce559225289f3a","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data/items"]},
"group#b4581f5ad54aa0af213a68ade73846c7ac92b1ec4dc38030116a22a6eb67d665":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4581f5ad54aa0af213a68ade73846c7ac92b1ec4dc38030116a22a6eb67d665","unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/flags"]},
"group#b7617b0b90de0632d943c3a789649c43d398b0eb23d57caae9c7bda24bddc78f":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_4","chunk_sha256":"e0e6c7b8bd867d865b858575c9371595b450b747f1a70801f16fe46808f264d0","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"b7617b0b90de0632d943c3a789649c43d398b0eb23d57caae9c7bda24bddc78f","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records"]},
"group#b630357846bf50d68e082c1fd9c06bd715af8aba9899bb9c77688a221bb86db5":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"b630357846bf50d68e082c1fd9c06bd715af8aba9899bb9c77688a221bb86db5","unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records/items"]},
"group#fe34abcf778a66a99b176be10cafaa5c30239c8bebb2c5fff1ad74aca5a57e22":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fe34abcf778a66a99b176be10cafaa5c30239c8bebb2c5fff1ad74aca5a57e22","unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args"]},
"group#248dc385c816c17918756c21771a144a0a53340747ca95c351b43d1f1629248d":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"248dc385c816c17918756c21771a144a0a53340747ca95c351b43d1f1629248d","unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/domain"]},
"group#f4b58a619795dc8eb4eba4a932fcaf5e58e5cd7ae344713d903834f44742b411":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4b58a619795dc8eb4eba4a932fcaf5e58e5cd7ae344713d903834f44742b411","unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/family"]},
"group#41c7acaf2fefbd463136fad019a5bab3f4c32b28cf6ed290a5b31d67ce588fb8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"41c7acaf2fefbd463136fad019a5bab3f4c32b28cf6ed290a5b31d67ce588fb8","unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/flags"]},
"group#91106816becada41a6b1547c54ae3c18f84e407fb1ff60724d7981469726a1d1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91106816becada41a6b1547c54ae3c18f84e407fb1ff60724d7981469726a1d1","unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/ifindex"]},
"group#c2fa56dd1bca14e549a505c5fc44c91f5a9b5edca5384f6bfd312fcb90e43316":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2fa56dd1bca14e549a505c5fc44c91f5a9b5edca5384f6bfd312fcb90e43316","unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/name"]},
"group#aaa9fc75d2f7aae11305c20daaad2568ffe9c2affc7db89897dfc71bfa225208":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aaa9fc75d2f7aae11305c20daaad2568ffe9c2affc7db89897dfc71bfa225208","unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/type"]},
"group#5739a67f563d501241ff5aa2b8792b240642359f1675948634287019fec5ce88":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5739a67f563d501241ff5aa2b8792b240642359f1675948634287019fec5ce88","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns"]},
"group#e0ffec605d38638bf085b17dd5c5f9920b7478a63260955530738c204bd9dd09":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e0ffec605d38638bf085b17dd5c5f9920b7478a63260955530738c204bd9dd09","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord"]},
"group#8d50d14234dececdb8c2bc96418ee736ed5905b7fe5591578e9e74c8c8414c55":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d50d14234dececdb8c2bc96418ee736ed5905b7fe5591578e9e74c8c8414c55","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses/items"]},
"group#2720378fd8f3d5a502beb193d365d2c915122ca9fdfb76e682b80074e858491d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2720378fd8f3d5a502beb193d365d2c915122ca9fdfb76e682b80074e858491d","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_domain"]},
"group#ae147b80cd81d85d4b60bc5b848bf586fb875049fea2ba513360866e4f2fb72b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae147b80cd81d85d4b60bc5b848bf586fb875049fea2ba513360866e4f2fb72b","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_name"]},
"group#a13d2a9a23bd07fa18cc856b664ea14ea4351c8ea4b8d354940ba7f1b6d7a6f7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a13d2a9a23bd07fa18cc856b664ea14ea4351c8ea4b8d354940ba7f1b6d7a6f7","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_type"]},
"group#f33ffc2a9e78e70490f802e1ae3b517d7aec1085a6b83b1c2cda2393e77b2da8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f33ffc2a9e78e70490f802e1ae3b517d7aec1085a6b83b1c2cda2393e77b2da8","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/flags"]},
"group#8a68869c1acd04e78cc25d0e2b5da4792852af1b31dd4cc0ec9f94e29193b582":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_2","chunk_sha256":"a100c9a98a8a5864e69b92156942781ca3662bf62614a25f26ce7ac3c8c8b344","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8a68869c1acd04e78cc25d0e2b5da4792852af1b31dd4cc0ec9f94e29193b582","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data"]},
"group#179da733a4b83ab126a9db3ae0a929962f494258de18ceccae4f403a317904c8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"179da733a4b83ab126a9db3ae0a929962f494258de18ceccae4f403a317904c8","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data/items"]},
"group#48dea6a388ca4b95c789b19af2d0eb093bf7f41403087550d0e4d41730a330c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48dea6a388ca4b95c789b19af2d0eb093bf7f41403087550d0e4d41730a330c5","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data"]},
"group#590644dacf1cf687f40bb327245f4eeac389f64725018125099e9d525fe8c869":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"590644dacf1cf687f40bb327245f4eeac389f64725018125099e9d525fe8c869","unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items"]},
"group#d7cbbce106c8fa8c3b46bb38214d1e4d0d126c18064ed4d0178ec54b321ee62f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7cbbce106c8fa8c3b46bb38214d1e4d0d126c18064ed4d0178ec54b321ee62f","unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items/items"]},
"group#ecccf0b6964e986bec34b51e2da5355c21b51ef4231b9d1dfdef70baf2cf3758":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ecccf0b6964e986bec34b51e2da5355c21b51ef4231b9d1dfdef70baf2cf3758","unstructured":"yes","targets":["method_input:revert_link#/methods/revert_link/args"]},
"group#168b3dc93ed5cebaef2b8deda4fedecc7691d8dbf902f47782e74fa977d10a56":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"168b3dc93ed5cebaef2b8deda4fedecc7691d8dbf902f47782e74fa977d10a56","unstructured":"no","targets":["method_input:revert_link#/methods/revert_link/args/properties/ifindex"]},
"group#31bebb4b1889ca6d3a59c0bde799fbf69e9d20c95f1a2d022759b9688c8e2e90":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31bebb4b1889ca6d3a59c0bde799fbf69e9d20c95f1a2d022759b9688c8e2e90","unstructured":"yes","targets":["method_result:revert_link#/methods/revert_link/returns"]},
"group#967ed4c4e7f2a3200b524d55c08a82a230fd84fa217193f64eb18788b74c4591":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"967ed4c4e7f2a3200b524d55c08a82a230fd84fa217193f64eb18788b74c4591","unstructured":"yes","targets":["method_result:revert_link#/methods/revert_link/returns/properties/disposition"]},
"group#edf6ce54f376f5e6f2c9def548263e63199d907b4299b64d624810af02b6adab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"edf6ce54f376f5e6f2c9def548263e63199d907b4299b64d624810af02b6adab","unstructured":"yes","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args"]},
"group#124d6bf7a708dd16d831286df64330d62718ba7ecb7978a708acd160d1309f76":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"124d6bf7a708dd16d831286df64330d62718ba7ecb7978a708acd160d1309f76","unstructured":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/enable"]},
"group#4e7603f9faa2a74d99d1cbd84a8a57f0914ea83c7a3b4af5fd2febf27f0418da":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e7603f9faa2a74d99d1cbd84a8a57f0914ea83c7a3b4af5fd2febf27f0418da","unstructured":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/ifindex"]},
"group#0fe2ef00c1f7955ea5b552991b38ff6fd2ff826f981af9f0712d55c73931efd3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0fe2ef00c1f7955ea5b552991b38ff6fd2ff826f981af9f0712d55c73931efd3","unstructured":"yes","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns"]},
"group#965a20def7817d1ac1da67fb366902b7b061d0d6e5f5b37a9147bf7ad294d70d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"965a20def7817d1ac1da67fb366902b7b061d0d6e5f5b37a9147bf7ad294d70d","unstructured":"yes","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns/properties/disposition"]},
"group#ac24608bfcdc5be1c6064caa5faf0e07d54adb5cd0c2b3f6f584b3f8f80f2020":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ac24608bfcdc5be1c6064caa5faf0e07d54adb5cd0c2b3f6f584b3f8f80f2020","unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args"]},
"group#6bf961c62fa6a470015f7023c024420d1a5c6e8e2335bdf6562948338e82e0f8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bf961c62fa6a470015f7023c024420d1a5c6e8e2335bdf6562948338e82e0f8","unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses"]},
"group#c1858fef7f959de6fbc44c45ecb487b96132e13cf1488805a1723053fe07e933":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1858fef7f959de6fbc44c45ecb487b96132e13cf1488805a1723053fe07e933","unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items"]},
"group#e5491f021959572e4563741cdacf4dcd99bdd3450e0472bd38e31e3682f9d00e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5491f021959572e4563741cdacf4dcd99bdd3450e0472bd38e31e3682f9d00e","unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/0"]},
"group#d9523ca54ba8d1f9037bab52c876b1d9907ac0a26e70116ee63957e6f41ff8fc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d9523ca54ba8d1f9037bab52c876b1d9907ac0a26e70116ee63957e6f41ff8fc","unstructured":"unresolved","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1"]},
"group#f5f9e6f35d3a02d9d1fb08eb51ddf6d40d348a2e1bd4eb01a35a6f98ce504724":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5f9e6f35d3a02d9d1fb08eb51ddf6d40d348a2e1bd4eb01a35a6f98ce504724","unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1/items"]},
"group#21e9e44e1bbb1f6f559dd4a9ebec4a10da211360a4e7b03b31a44657a318f814":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21e9e44e1bbb1f6f559dd4a9ebec4a10da211360a4e7b03b31a44657a318f814","unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/ifindex"]},
"group#b0b635aee0120d9819db57a975087e70724d4a93d9198fb2e4eef7e90d672c37":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b0b635aee0120d9819db57a975087e70724d4a93d9198fb2e4eef7e90d672c37","unstructured":"yes","targets":["method_result:set_link_dns#/methods/set_link_dns/returns"]},
"group#e194a4348b7ca39df51cc3655ea08424b8fe0778efe896097d042704fc2c3610":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e194a4348b7ca39df51cc3655ea08424b8fe0778efe896097d042704fc2c3610","unstructured":"yes","targets":["method_result:set_link_dns#/methods/set_link_dns/returns/properties/disposition"]},
"group#e68e8c7bb14dfc9511e70f9ea3efe0ad7fbda7d32ff0bff3d9062b5071f5c9e9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e68e8c7bb14dfc9511e70f9ea3efe0ad7fbda7d32ff0bff3d9062b5071f5c9e9","unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args"]},
"group#af11d010a0ec3ef86de585fdaa4c295892b9ff3f312ee733369dcebac3053da0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af11d010a0ec3ef86de585fdaa4c295892b9ff3f312ee733369dcebac3053da0","unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses"]},
"group#01f928a2080042c01e3908bd00b85ece42b427109491caff647a85153abd2b14":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"01f928a2080042c01e3908bd00b85ece42b427109491caff647a85153abd2b14","unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items"]},
"group#bb5a3fdec16da65133d96efcc04eb26f5c6365ba443822fbf2e67f580dc6157f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb5a3fdec16da65133d96efcc04eb26f5c6365ba443822fbf2e67f580dc6157f","unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/0"]},
"group#adfb88fbc516a7ce085c4c90443d89c4038680c3fe5271b4ed41002381fb8665":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"adfb88fbc516a7ce085c4c90443d89c4038680c3fe5271b4ed41002381fb8665","unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1"]},
"group#5cc8b32c42ae157d7043fea1eaaf5dc0ac5820cd5415cd73320f0ce02de57471":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cc8b32c42ae157d7043fea1eaaf5dc0ac5820cd5415cd73320f0ce02de57471","unstructured":"no","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1/items"]},
"group#e39972d3ad6c2a7bc24d89be0002bea123f3a8906b0ea24a14ed38a8e382c660":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e39972d3ad6c2a7bc24d89be0002bea123f3a8906b0ea24a14ed38a8e382c660","unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/2"]},
"group#04f9ae3f09091357de0398430fc6e434e9e338437c322306332c404e22c7238b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04f9ae3f09091357de0398430fc6e434e9e338437c322306332c404e22c7238b","unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/3"]},
"group#fb0f5e0ff44231cd15c3ad9061330a5eb660036bf570834df0bed16032f193f4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb0f5e0ff44231cd15c3ad9061330a5eb660036bf570834df0bed16032f193f4","unstructured":"no","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/ifindex"]},
"group#13c1f3976504f29d474bc7d1ec6c9089f0ab06754e0f4d16b84d972d405e85df":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"13c1f3976504f29d474bc7d1ec6c9089f0ab06754e0f4d16b84d972d405e85df","unstructured":"yes","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns"]},
"group#801e9934b41c1c4985e9187895c23e3fe70479412dca074c9eda6dfbb106e0b2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"801e9934b41c1c4985e9187895c23e3fe70479412dca074c9eda6dfbb106e0b2","unstructured":"yes","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns/properties/disposition"]},
"group#78fbd099923583824d98a77fdb6cfb4e9f5dde9eeed4f4ef0bb7a446c74d0aab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"78fbd099923583824d98a77fdb6cfb4e9f5dde9eeed4f4ef0bb7a446c74d0aab","unstructured":"yes","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args"]},
"group#bfc451a788fe4085bd8a0d140c25be102aa762744c3e4c20a03e75151435b0bc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfc451a788fe4085bd8a0d140c25be102aa762744c3e4c20a03e75151435b0bc","unstructured":"no","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/ifindex"]},
"group#89323549e86636374737613a20f15b1a13432e913fcb4d6cb11f51878ad60214":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89323549e86636374737613a20f15b1a13432e913fcb4d6cb11f51878ad60214","unstructured":"yes","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/mode"]},
"group#e8199413f83633a20bab4d1fc1ab5127cb1d824d187d946cb08506359481834f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e8199413f83633a20bab4d1fc1ab5127cb1d824d187d946cb08506359481834f","unstructured":"yes","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns"]},
"group#127fb3646f58823d94564cc52c5c8bd474a59c6824ec9a17b45b73ad7900c728":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"127fb3646f58823d94564cc52c5c8bd474a59c6824ec9a17b45b73ad7900c728","unstructured":"yes","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns/properties/disposition"]},
"group#d0b94c7b73e29bc48bc67c03817b3356ba50ea02ee6b3093b402ce1366b8d08a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d0b94c7b73e29bc48bc67c03817b3356ba50ea02ee6b3093b402ce1366b8d08a","unstructured":"yes","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args"]},
"group#f19e33f4056bbba75746466cfa23dace65a86c2d91c1c19ac6fda0eb0514312a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f19e33f4056bbba75746466cfa23dace65a86c2d91c1c19ac6fda0eb0514312a","unstructured":"no","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/ifindex"]},
"group#fff5dd2cf1fcd0c49bd8a157936e4ca6488f7688805ba58999aaaf26ca3cfc90":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fff5dd2cf1fcd0c49bd8a157936e4ca6488f7688805ba58999aaaf26ca3cfc90","unstructured":"yes","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/mode"]},
"group#02128ff1643904735724c77b7bbda141a4378cc6c4e72e4bf04e1ad9137d8419":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"02128ff1643904735724c77b7bbda141a4378cc6c4e72e4bf04e1ad9137d8419","unstructured":"yes","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns"]},
"group#0dc84b474e903c6bd2871352e84864457d4d863b702e4958f5991bfd1e616685":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0dc84b474e903c6bd2871352e84864457d4d863b702e4958f5991bfd1e616685","unstructured":"yes","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns/properties/disposition"]},
"group#8332b2e1706f833e14f26572fd5ae9dcf419168260e70a6c0bb84644f7725e13":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8332b2e1706f833e14f26572fd5ae9dcf419168260e70a6c0bb84644f7725e13","unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args"]},
"group#f45f0b159219e26145c3ce7d7ddefbd3cbeeb3999fa1c2dded2025afcc4d46fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f45f0b159219e26145c3ce7d7ddefbd3cbeeb3999fa1c2dded2025afcc4d46fb","unstructured":"unresolved","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/ifindex"]},
"group#50ee5a5f890e1c6bffa46603b96ea445e2b372380e23cabc1fd65ecc89361662":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50ee5a5f890e1c6bffa46603b96ea445e2b372380e23cabc1fd65ecc89361662","unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names"]},
"group#5293e0bfb5bdd96e4a2b9394b2d8daba27777d8de977b635757cd742550ef4cc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5293e0bfb5bdd96e4a2b9394b2d8daba27777d8de977b635757cd742550ef4cc","unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names/items"]},
"group#3bc656a4416376572f43fffe3fb8a56dfc3ecf246aa736f5605507dbdbe58313":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3bc656a4416376572f43fffe3fb8a56dfc3ecf246aa736f5605507dbdbe58313","unstructured":"yes","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns"]},
"group#d9f714b8d903c2b85cc98c0769f01914d41627c9a323fb5051ebd431576ea8a0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d9f714b8d903c2b85cc98c0769f01914d41627c9a323fb5051ebd431576ea8a0","unstructured":"yes","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns/properties/disposition"]},
"group#484b421647e06a3a1fa007182367ed3a3818d208e66223d52767b4efb9041ebb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"484b421647e06a3a1fa007182367ed3a3818d208e66223d52767b4efb9041ebb","unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args"]},
"group#420f7236b1e8644dd294bbd8ebc73ccb0a19cec626c232e0da25d4066dd7559f":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_2","chunk_sha256":"60bbb04aa0d148a51e18dbf2d548313433eced3234dcd52eaf3276959e6b40d3","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":670,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"420f7236b1e8644dd294bbd8ebc73ccb0a19cec626c232e0da25d4066dd7559f","unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains"]},
"group#9f2767dfd39ea2928e037697234d9793b535b8909d446375ae3ca7d16c8f7288":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f2767dfd39ea2928e037697234d9793b535b8909d446375ae3ca7d16c8f7288","unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items"]},
"group#3e272f4e2928f36cbc43b95bbf0a5aef21280033285e74c83f25251a94da0673":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e272f4e2928f36cbc43b95bbf0a5aef21280033285e74c83f25251a94da0673","unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/0"]},
"group#ebd1f482a80feb92c17510372a90fee91c37561ccf7cd4413515ea0a46d6fa74":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_2513","chunk_sha256":"5f3066b3d0a93a320aa357bc066103b7fe8568218003458261a720045382bc5c","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ebd1f482a80feb92c17510372a90fee91c37561ccf7cd4413515ea0a46d6fa74","unstructured":"no","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/1"]},
"group#aabe45714e8da94adfd7d2bd01678d477c3573164c929ec7c701c010b7fcc703":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aabe45714e8da94adfd7d2bd01678d477c3573164c929ec7c701c010b7fcc703","unstructured":"unresolved","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/ifindex"]},
"group#6b02f859b962f054b1178a166982a01a76a5849d0550239af23e9cf436f5cf18":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6b02f859b962f054b1178a166982a01a76a5849d0550239af23e9cf436f5cf18","unstructured":"yes","targets":["method_result:set_link_domains#/methods/set_link_domains/returns"]},
"group#dce2ace73ff05f2fe1608104aff68f9943aad2d05d5fc19397c6ac91a8084a62":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"dce2ace73ff05f2fe1608104aff68f9943aad2d05d5fc19397c6ac91a8084a62","unstructured":"yes","targets":["method_result:set_link_domains#/methods/set_link_domains/returns/properties/disposition"]},
"group#9f062ebc2f92b2ae054d4e30b7a9d901b5f775b9dab602be5f962dd3726d0622":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f062ebc2f92b2ae054d4e30b7a9d901b5f775b9dab602be5f962dd3726d0622","unstructured":"yes","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args"]},
"group#5f3511a31aacc7f15fb49f1412979cd4505d1418e2cb172d9f36297d67e1a128":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f3511a31aacc7f15fb49f1412979cd4505d1418e2cb172d9f36297d67e1a128","unstructured":"no","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/ifindex"]},
"group#bb2ed7eb649514089ad6a5ca8e691aab842795eac94187b36f7670d86148e1c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bb2ed7eb649514089ad6a5ca8e691aab842795eac94187b36f7670d86148e1c5","unstructured":"yes","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/mode"]},
"group#6e4fd8ba36736b8c25a932867d8eb8b0ec8f438a6aa21a0fd379fb3111e5a78c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e4fd8ba36736b8c25a932867d8eb8b0ec8f438a6aa21a0fd379fb3111e5a78c","unstructured":"yes","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns"]},
"group#ac5913e0af12cdf0bdee4e19c324d24a22b94f2d6689ec504ae003b44109e074":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ac5913e0af12cdf0bdee4e19c324d24a22b94f2d6689ec504ae003b44109e074","unstructured":"yes","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns/properties/disposition"]},
"group#8d0b65c8eca7ec8869f5002d52c9ed43332ff86f5f64e9847bc3ba507e1f12b2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d0b65c8eca7ec8869f5002d52c9ed43332ff86f5f64e9847bc3ba507e1f12b2","unstructured":"yes","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args"]},
"group#cd5137245105a3090a3b64badd9ba0d23e79f3e98e114ca3a55094e639c2c449":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd5137245105a3090a3b64badd9ba0d23e79f3e98e114ca3a55094e639c2c449","unstructured":"no","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/ifindex"]},
"group#b6c243dbf76d6e1d9a3269dcebda4d04a6f0dcff3b495f3a32de5f70d8d133ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b6c243dbf76d6e1d9a3269dcebda4d04a6f0dcff3b495f3a32de5f70d8d133ed","unstructured":"yes","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/mode"]},
"group#bd2b47c904be6a184f3b1b559a4862b6bb01c351ae163b9c1d758d57d0c949db":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bd2b47c904be6a184f3b1b559a4862b6bb01c351ae163b9c1d758d57d0c949db","unstructured":"yes","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns"]},
"group#fd505952dc90842d78142ee51e43e7c36a830e0d4b73e1a4b231b5af21ebe7bc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fd505952dc90842d78142ee51e43e7c36a830e0d4b73e1a4b231b5af21ebe7bc","unstructured":"yes","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns/properties/disposition"]},
"group#22b0c451c14181d416efb7dce7b33f1c2ebb1b558af5cbc5229a421b9e4fdf08":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"22b0c451c14181d416efb7dce7b33f1c2ebb1b558af5cbc5229a421b9e4fdf08","unstructured":"yes","targets":["method_input:unregister_service#/methods/unregister_service/args"]},
"group#3824d6d34178218f34127629e1c263c341bb257b87439b17175c30cb22b24447":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3824d6d34178218f34127629e1c263c341bb257b87439b17175c30cb22b24447","unstructured":"yes","targets":["method_input:unregister_service#/methods/unregister_service/args/properties/service_path"]},
"group#04ecddac862c4af97fee97f52f940ecbe008ec1f414c2e3e40a778f0496318c2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"04ecddac862c4af97fee97f52f940ecbe008ec1f414c2e3e40a778f0496318c2","unstructured":"yes","targets":["method_result:unregister_service#/methods/unregister_service/returns"]},
"group#d19abc91665fdc42fd8276916b6cfa00d9d572c7058ede903a6b0787c8791956":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d19abc91665fdc42fd8276916b6cfa00d9d572c7058ede903a6b0787c8791956","unstructured":"yes","targets":["method_result:unregister_service#/methods/unregister_service/returns/properties/disposition"]}
}"####,
    }
}
// End source-owned Jev field context.
