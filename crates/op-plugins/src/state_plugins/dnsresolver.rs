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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c22cd0122b9fc76e671eae561dff180b9091015b581c5e3d5d72f098ee7d11a1","st":[29,770,3],"unstructured":"no","semantic_type_hint":"index"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ceefbf5f3f84d56a5829198dd0495278edcb83e268464318354ccd61af9954c","st":[30,560,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub family: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f323c377d3deb56691413e8fb8f15934ed812d1c236f3ab34502bca8b604932d","st":[3,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub address: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsName {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44ccd97b3797304b1bfe07adfb211354e35e2cb2702be114d333b79d7b802fd7","st":[29,770,3],"unstructured":"no","semantic_type_hint":"index"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5835fb4f3ade897c5fd0940aeddcc04242a51ec5bd6849056c539461733cd4e9","st":[66,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41aafcd568a047c6d9a7f8bff3f1a9e7c5b60bcba42cff6cb6d7f841be953bc2","st":[29,800,3],"unstructured":"no","semantic_type_hint":"index"} */ pub ifindex: i32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db4ae8b86efeed2e548370dc064e84f244bdc569fb9d04db3ade580175d114fa","st":[30,860,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub class: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7f66653cc25fe988b0b107ae97d84d455b86b80101c34c16170f368c0346182","st":[19,650,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ pub record_type: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"043c2f0b5ccf03e4f119c146d4db2b988f41d947e06e1c9a2b6ff7b8eabbaa3c","st":[3,670,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub data: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, zbus::zvariant::Type)]
pub struct DnsServiceRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14823842676aa33a3182ad751c426532b39af1256fa87a41e6581f77442b1b93","st":[30,840,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub priority: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf07fadcab0241b06bb8115e38c1b9553f58bd773a2f68cda7aefaada15c7a70","st":[30,960,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub weight: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72be2d9fc02dba714cb6f3700968448d0a8094b285f895a225ee6dcde9863d84","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ffa2e0d206b1099ee935bb48a5d156e9908a0c2f85b6b269b1fd713617bde46b","st":[28,960,1],"unstructured":"yes","semantic_type_hint":"hostname"} */ pub hostname: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8e85825ce525861e8f08df4cf4ce63c071c23afd1607a32e37e7a30d889710ae","st":[3,860,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub addresses: Vec<DnsAddress>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20478a300a8f48a2f4970e32564cb44f6c741cafe515f61c5a61632ed51f2589","st":[28,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub canonical: String,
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
"group#c22cd0122b9fc76e671eae561dff180b9091015b581c5e3d5d72f098ee7d11a1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c22cd0122b9fc76e671eae561dff180b9091015b581c5e3d5d72f098ee7d11a1","st":[29,770,3],"unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/ifindex","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/ifindex"]},
"group#0ceefbf5f3f84d56a5829198dd0495278edcb83e268464318354ccd61af9954c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ceefbf5f3f84d56a5829198dd0495278edcb83e268464318354ccd61af9954c","st":[30,560,3],"unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/family","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/family"]},
"group#f323c377d3deb56691413e8fb8f15934ed812d1c236f3ab34502bca8b604932d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f323c377d3deb56691413e8fb8f15934ed812d1c236f3ab34502bca8b604932d","st":[3,590,3],"unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address"]},
"group#44ccd97b3797304b1bfe07adfb211354e35e2cb2702be114d333b79d7b802fd7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44ccd97b3797304b1bfe07adfb211354e35e2cb2702be114d333b79d7b802fd7","st":[29,770,3],"unstructured":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/ifindex"]},
"group#5835fb4f3ade897c5fd0940aeddcc04242a51ec5bd6849056c539461733cd4e9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5835fb4f3ade897c5fd0940aeddcc04242a51ec5bd6849056c539461733cd4e9","st":[66,440,3],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName/properties/name"]},
"group#41aafcd568a047c6d9a7f8bff3f1a9e7c5b60bcba42cff6cb6d7f841be953bc2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41aafcd568a047c6d9a7f8bff3f1a9e7c5b60bcba42cff6cb6d7f841be953bc2","st":[29,800,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/ifindex"]},
"group#db4ae8b86efeed2e548370dc064e84f244bdc569fb9d04db3ade580175d114fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db4ae8b86efeed2e548370dc064e84f244bdc569fb9d04db3ade580175d114fa","st":[30,860,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/class"]},
"group#d7f66653cc25fe988b0b107ae97d84d455b86b80101c34c16170f368c0346182":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7f66653cc25fe988b0b107ae97d84d455b86b80101c34c16170f368c0346182","st":[19,650,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/record_type"]},
"group#043c2f0b5ccf03e4f119c146d4db2b988f41d947e06e1c9a2b6ff7b8eabbaa3c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"043c2f0b5ccf03e4f119c146d4db2b988f41d947e06e1c9a2b6ff7b8eabbaa3c","st":[3,670,3],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data"]},
"group#14823842676aa33a3182ad751c426532b39af1256fa87a41e6581f77442b1b93":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14823842676aa33a3182ad751c426532b39af1256fa87a41e6581f77442b1b93","st":[30,840,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/priority"]},
"group#cf07fadcab0241b06bb8115e38c1b9553f58bd773a2f68cda7aefaada15c7a70":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf07fadcab0241b06bb8115e38c1b9553f58bd773a2f68cda7aefaada15c7a70","st":[30,960,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/weight"]},
"group#72be2d9fc02dba714cb6f3700968448d0a8094b285f895a225ee6dcde9863d84":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72be2d9fc02dba714cb6f3700968448d0a8094b285f895a225ee6dcde9863d84","st":[50,1000,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/port"]},
"group#ffa2e0d206b1099ee935bb48a5d156e9908a0c2f85b6b269b1fd713617bde46b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ffa2e0d206b1099ee935bb48a5d156e9908a0c2f85b6b269b1fd713617bde46b","st":[28,960,1],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/hostname"]},
"group#8e85825ce525861e8f08df4cf4ce63c071c23afd1607a32e37e7a30d889710ae":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8e85825ce525861e8f08df4cf4ce63c071c23afd1607a32e37e7a30d889710ae","st":[3,860,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses"]},
"group#20478a300a8f48a2f4970e32564cb44f6c741cafe515f61c5a61632ed51f2589":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20478a300a8f48a2f4970e32564cb44f6c741cafe515f61c5a61632ed51f2589","st":[28,630,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/canonical"]},
"group#307aa6f8c8d828c24c84f36d452601690e1f611af2ded0408062981c5dbe6a65":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"307aa6f8c8d828c24c84f36d452601690e1f611af2ded0408062981c5dbe6a65","st":[76,960,1],"unstructured":"no","targets":["state#/fields/version"]},
"group#76a613a5a00ca26202935b31e1221ab27cb7c0c0a7c0522a2c5076570c0dff0a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76a613a5a00ca26202935b31e1221ab27cb7c0c0a7c0522a2c5076570c0dff0a","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/items"]},
"group#155be786ce674825ef5b9f2842c7d2d2c18d2e27230c3de5c84d59a55e144ad6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"155be786ce674825ef5b9f2842c7d2d2c18d2e27230c3de5c84d59a55e144ad6","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/items/field_type/array"]},
"group#93bc4be0b110ba1537f7771ebdc0f45d6c0b97aa04d1fc9ef35fef3b913279bc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"93bc4be0b110ba1537f7771ebdc0f45d6c0b97aa04d1fc9ef35fef3b913279bc","st":[65,1000,2],"unstructured":"yes","targets":["method_input:flush_caches#/methods/flush_caches/args"]},
"group#978bbd4251bc5524cf9a2251c3abadcc9a7fde2d004d82c7bbc1bb7d5e7fc321":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"978bbd4251bc5524cf9a2251c3abadcc9a7fde2d004d82c7bbc1bb7d5e7fc321","st":[65,1000,2],"unstructured":"yes","targets":["method_result:flush_caches#/methods/flush_caches/returns"]},
"group#17921d001191549854d445a24faf2a0103dca7c8cea872dc7b1363f893862bc8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"17921d001191549854d445a24faf2a0103dca7c8cea872dc7b1363f893862bc8","st":[64,800,3],"unstructured":"yes","targets":["method_result:flush_caches#/methods/flush_caches/returns/properties/disposition"]},
"group#b529310ca90c0dce2277b34df745b29686b202d179d159b5fc4bf88e5d060615":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b529310ca90c0dce2277b34df745b29686b202d179d159b5fc4bf88e5d060615","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_link#/methods/get_link/args"]},
"group#5b5afd6ded530c0dd508dbb9d6b8412099009439a80b0bd70dfea1f6d501e4ab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b5afd6ded530c0dd508dbb9d6b8412099009439a80b0bd70dfea1f6d501e4ab","st":[29,730,3],"unstructured":"no","targets":["method_input:get_link#/methods/get_link/args/properties/ifindex"]},
"group#c2238e2d579e886bf646e12f3b7c63835bd621e52b18a7593382c974c2d6ad44":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c2238e2d579e886bf646e12f3b7c63835bd621e52b18a7593382c974c2d6ad44","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_link#/methods/get_link/returns"]},
"group#2fb386d135a3f9f957be331f470ccf7995072280c3b135e7bd170b8b3f5f4751":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fb386d135a3f9f957be331f470ccf7995072280c3b135e7bd170b8b3f5f4751","st":[22,540,3],"unstructured":"yes","targets":["method_result:get_link#/methods/get_link/returns/properties/path"]},
"group#02a50b550cf961d353519f560f70b0aed9b3749c51ae0956cc31573e8421a983":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"02a50b550cf961d353519f560f70b0aed9b3749c51ae0956cc31573e8421a983","st":[65,1000,2],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args"]},
"group#a71c3004a6f17da5b49ca9ce96edfa0be8232d78900a0ce59d02efe9a6557c21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a71c3004a6f17da5b49ca9ce96edfa0be8232d78900a0ce59d02efe9a6557c21","st":[57,730,3],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/id"]},
"group#cf462ee50ab3facf28dd3851e9356ec997fdd77eb6a10520ef3cd0fa4ac46dbf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf462ee50ab3facf28dd3851e9356ec997fdd77eb6a10520ef3cd0fa4ac46dbf","st":[66,390,3],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/name_template"]},
"group#518c3f39bbdcea60c88140e1928d1d361a74da565885f5f187cf69ced182fca5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"518c3f39bbdcea60c88140e1928d1d361a74da565885f5f187cf69ced182fca5","st":[50,1000,3],"unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/port"]},
"group#ba2ed757b18cc1b08438d345044bd2d835d88b6fa1b367925a2d9cd6eff80e7f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba2ed757b18cc1b08438d345044bd2d835d88b6fa1b367925a2d9cd6eff80e7f","st":[30,880,3],"unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/priority"]},
"group#3f9c999b61e34a1af44c74aa40f5a270582c8252cea7b65cb9091a81ab99f0ec":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[30,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f9c999b61e34a1af44c74aa40f5a270582c8252cea7b65cb9091a81ab99f0ec","st":[3,850,3],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/txt"]},
"group#f88959a918bc41224822546648c47d081fe83221aca6a0ddc279c6383a78c010":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f88959a918bc41224822546648c47d081fe83221aca6a0ddc279c6383a78c010","st":[65,1000,2],"unstructured":"yes","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items"]},
"group#cffd4f17a74c045b308fd0283570e4ba027362f22fda35262a2fecf9aa83bd2f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cffd4f17a74c045b308fd0283570e4ba027362f22fda35262a2fecf9aa83bd2f","st":[3,1000,2],"unstructured":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties"]},
"group#38b776e6025247f204f3b94a6f2afeeb9623480f2492a00d3e62cbf88108228b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38b776e6025247f204f3b94a6f2afeeb9623480f2492a00d3e62cbf88108228b","st":[30,750,3],"unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/txt/items/additionalProperties/items"]},
"group#9302a0368127fa0c02299b25010dd27e70ba890d6a337e9fbeaed61db4b0e00b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9302a0368127fa0c02299b25010dd27e70ba890d6a337e9fbeaed61db4b0e00b","st":[19,630,3],"unstructured":"unresolved","targets":["method_input:register_service#/methods/register_service/args/properties/type_"]},
"group#814c69412e0e900c8d4d9804bddbb14e527b626f4d01655a496adb439f2859a7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"814c69412e0e900c8d4d9804bddbb14e527b626f4d01655a496adb439f2859a7","st":[30,930,3],"unstructured":"no","targets":["method_input:register_service#/methods/register_service/args/properties/weight"]},
"group#2cbbe34fecf95d9c0b3ec35550de5ac3102c54c0bb53b7f5be1f6a82c45c6c05":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2cbbe34fecf95d9c0b3ec35550de5ac3102c54c0bb53b7f5be1f6a82c45c6c05","st":[65,1000,2],"unstructured":"yes","targets":["method_result:register_service#/methods/register_service/returns"]},
"group#e1dd071cc3df9dec0608d3f12e5652474a0354687bb77cc8193d7ed27f4ec263":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1dd071cc3df9dec0608d3f12e5652474a0354687bb77cc8193d7ed27f4ec263","st":[22,330,3],"unstructured":"yes","targets":["method_result:register_service#/methods/register_service/returns/properties/service_path"]},
"group#4575239e06c979f6ae02313c7e69538b3ef83c67129c38bc2ab7b7c0e6ab9e4d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4575239e06c979f6ae02313c7e69538b3ef83c67129c38bc2ab7b7c0e6ab9e4d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:reset_server_features#/methods/reset_server_features/args"]},
"group#92750138d20515d2dcfb7e55c18096456a1b6f712228842c17d4414ec5d4ac34":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"92750138d20515d2dcfb7e55c18096456a1b6f712228842c17d4414ec5d4ac34","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reset_server_features#/methods/reset_server_features/returns"]},
"group#ac7c54b30ac13f76f8575bfb84f97f84335879493b0df3453b826c18c61ca0a2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ac7c54b30ac13f76f8575bfb84f97f84335879493b0df3453b826c18c61ca0a2","st":[64,820,3],"unstructured":"yes","targets":["method_result:reset_server_features#/methods/reset_server_features/returns/properties/disposition"]},
"group#e190278821977d5533a1e11d33c764193687767e485487d786fefd89c360efa6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e190278821977d5533a1e11d33c764193687767e485487d786fefd89c360efa6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:reset_statistics#/methods/reset_statistics/args"]},
"group#6e62e6068873afff14b23f8f9216c34504a1baf4695a47f6230e3dc65f653858":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e62e6068873afff14b23f8f9216c34504a1baf4695a47f6230e3dc65f653858","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reset_statistics#/methods/reset_statistics/returns"]},
"group#ffa092ff517e18ac2af572a2659499df1e109638fb23165feb0140dbd9340d45":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ffa092ff517e18ac2af572a2659499df1e109638fb23165feb0140dbd9340d45","st":[64,690,3],"unstructured":"yes","targets":["method_result:reset_statistics#/methods/reset_statistics/returns/properties/disposition"]},
"group#601225905377fb272a86126a3948244dda28fc1f0301e2b9f70bb4b1c76a9040":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"601225905377fb272a86126a3948244dda28fc1f0301e2b9f70bb4b1c76a9040","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve_address#/methods/resolve_address/args"]},
"group#be077c661d48ee21d87579a0931f197b97badb8b7e96b67739812780f87d836f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be077c661d48ee21d87579a0931f197b97badb8b7e96b67739812780f87d836f","st":[31,440,3],"unstructured":"yes","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address"]},
"group#a5e0f2e0412ef2304e4d122dfae01719be8071667d58bc66e3628c43846ceac5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,1000],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5e0f2e0412ef2304e4d122dfae01719be8071667d58bc66e3628c43846ceac5","st":[30,480,3],"unstructured":"unresolved","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/address/items"]},
"group#223537b828b06e1462059d4bea32a2c816482d41b44d7fffd66bdb1edff2acf4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"223537b828b06e1462059d4bea32a2c816482d41b44d7fffd66bdb1edff2acf4","st":[30,700,3],"unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/family"]},
"group#eb20228582e44353e12a47bde5dfa21e255ae38c60d2e105d0676fb25ef65cf5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb20228582e44353e12a47bde5dfa21e255ae38c60d2e105d0676fb25ef65cf5","st":[30,980,3],"unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/flags"]},
"group#8da5b5bee507835e91494821775f606ea5a24379a03f90bdee35d2200dd30381":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8da5b5bee507835e91494821775f606ea5a24379a03f90bdee35d2200dd30381","st":[29,760,3],"unstructured":"no","targets":["method_input:resolve_address#/methods/resolve_address/args/properties/ifindex"]},
"group#25d5d3772c45e6fcf18d91555fdd3b3c7b29c42b42801ce3bebe70402926ef41":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"25d5d3772c45e6fcf18d91555fdd3b3c7b29c42b42801ce3bebe70402926ef41","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns"]},
"group#f931d9304046fdff691581d218f9f1d5f96ca8025c1f9a61208bd7407e95e4db":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f931d9304046fdff691581d218f9f1d5f96ca8025c1f9a61208bd7407e95e4db","st":[65,820,3],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/$defs/DnsName"]},
"group#ae2d0b491270de65be6b18a991d4d6b4e3ad1e24dcb9a9ff3618d1bca497b3da":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae2d0b491270de65be6b18a991d4d6b4e3ad1e24dcb9a9ff3618d1bca497b3da","st":[30,900,3],"unstructured":"no","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/flags"]},
"group#ac7e869de3b1149ef67e53326b0051984ba670ea696788fef1f54bbd86acc279":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac7e869de3b1149ef67e53326b0051984ba670ea696788fef1f54bbd86acc279","st":[3,600,3],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names"]},
"group#682b7dab763f0fcc037e36b0201231b946ffc262033a857a68483f73072a04ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"682b7dab763f0fcc037e36b0201231b946ffc262033a857a68483f73072a04ed","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve_address#/methods/resolve_address/returns/properties/names/items"]},
"group#9fe58ff38b199bd509534bdeea341ff6f4c010a9f5de302a437de4fe629ed0f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9fe58ff38b199bd509534bdeea341ff6f4c010a9f5de302a437de4fe629ed0f0","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args"]},
"group#61f71479731e3c2e292790b1c36390c8dd2f7486d056564324bc5d71bb3359f0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61f71479731e3c2e292790b1c36390c8dd2f7486d056564324bc5d71bb3359f0","st":[30,620,3],"unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/family"]},
"group#b7c790ff3ed86d2cdb59c5f58328d5820a8a85cbd44cba550efda418a0b42b57":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7c790ff3ed86d2cdb59c5f58328d5820a8a85cbd44cba550efda418a0b42b57","st":[30,850,3],"unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/flags"]},
"group#abcd38e80c635d1373fbf6ca85b9da66ea48042a0e1ab28b45ccfbee6d0fb75f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abcd38e80c635d1373fbf6ca85b9da66ea48042a0e1ab28b45ccfbee6d0fb75f","st":[29,760,3],"unstructured":"no","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/ifindex"]},
"group#71f577fac3c5817062036d26ebb46f211fa9ed1bf6ec33d4282fef1448a13634":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71f577fac3c5817062036d26ebb46f211fa9ed1bf6ec33d4282fef1448a13634","st":[28,660,3],"unstructured":"yes","targets":["method_input:resolve_hostname#/methods/resolve_hostname/args/properties/name"]},
"group#6015d8f5c2fc0733e5a0f3e36d85bdad7b1e7835cac0d1141b16fd7f1d913e58":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6015d8f5c2fc0733e5a0f3e36d85bdad7b1e7835cac0d1141b16fd7f1d913e58","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns"]},
"group#8d3fda6c31e991faa576a002b825cad2416f0432957bcd3722be251eb3da3350":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_1","chunk_sha256":"3a9e5cc4450e3278f455172d47c2c9a5dea680ec3f64fe5951ad23f996065dc3","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8d3fda6c31e991faa576a002b825cad2416f0432957bcd3722be251eb3da3350","st":[65,860,3],"unstructured":"unresolved","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress"]},
"group#67646146957b18288e49cfff144d597001160fe42ade33243c5a240c09eeb1fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67646146957b18288e49cfff144d597001160fe42ade33243c5a240c09eeb1fa","st":[31,450,3],"unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/$defs/DnsAddress/properties/address/items","method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsAddress/properties/address/items"]},
"group#fb617189dee560c2b37da8e99af39102a55bc6d593ff4d9b624d34cdfac238ef":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"fb617189dee560c2b37da8e99af39102a55bc6d593ff4d9b624d34cdfac238ef","st":[3,930,3],"unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses"]},
"group#ac0a9535fe2cdb5d8e33eab35a7904ca62ab230f4908b88fcfa2dd75d20fceba":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_3","chunk_sha256":"b3a166f69ede7fe953be7e089811b878eafb69fad83df9730d8c71df8ac3c918","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":400,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ac0a9535fe2cdb5d8e33eab35a7904ca62ab230f4908b88fcfa2dd75d20fceba","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/addresses/items"]},
"group#dc7aa56252532442292099c709c978351be0c5b73ecad468769c34b1e1824b78":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc7aa56252532442292099c709c978351be0c5b73ecad468769c34b1e1824b78","st":[28,630,3],"unstructured":"yes","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/canonical"]},
"group#9a9fa44aea1c435defa419f8332396e7de8ee7c79d1999f8bff5913641615b4b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a9fa44aea1c435defa419f8332396e7de8ee7c79d1999f8bff5913641615b4b","st":[30,870,3],"unstructured":"no","targets":["method_result:resolve_hostname#/methods/resolve_hostname/returns/properties/flags"]},
"group#4c7a83136114f22798886190de0ebfd6de82f34178334ac78d0439a061005327":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c7a83136114f22798886190de0ebfd6de82f34178334ac78d0439a061005327","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve_record#/methods/resolve_record/args"]},
"group#6be0be76128d75ae7f07c90b8b1856d504d69bf1f0b610f019b28f9b1d39c0e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6be0be76128d75ae7f07c90b8b1856d504d69bf1f0b610f019b28f9b1d39c0e0","st":[30,570,3],"unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/class"]},
"group#6ebe98d2046b78e8c41d5ff06d1f8ea9178acc861a32117b414ef9534a10ac2d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ebe98d2046b78e8c41d5ff06d1f8ea9178acc861a32117b414ef9534a10ac2d","st":[30,900,3],"unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/flags"]},
"group#99490751b4134de812dd1c66d02cede4f804fc55198f35eeae7e1eb587646aa8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99490751b4134de812dd1c66d02cede4f804fc55198f35eeae7e1eb587646aa8","st":[29,760,3],"unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/ifindex"]},
"group#830257e9966926b28900acae024a4f8b8216832526b3a62e78f407de41ed2bb6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"830257e9966926b28900acae024a4f8b8216832526b3a62e78f407de41ed2bb6","st":[16,830,3],"unstructured":"yes","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/name"]},
"group#cd66c2477e5175534c99dd73e1895fe2d8360dd76f4a5516fca7c7a3615f198d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd66c2477e5175534c99dd73e1895fe2d8360dd76f4a5516fca7c7a3615f198d","st":[19,630,3],"unstructured":"no","targets":["method_input:resolve_record#/methods/resolve_record/args/properties/record_type"]},
"group#2a19802341d44a17ffdf675ff4c5d2441bd661ffd72a711a28c1dabb282ec6b0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a19802341d44a17ffdf675ff4c5d2441bd661ffd72a711a28c1dabb282ec6b0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns"]},
"group#1a43d5387a56f6f2f2bcb82121c185d825315e91734fb761be58bd64d68e6be6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1a43d5387a56f6f2f2bcb82121c185d825315e91734fb761be58bd64d68e6be6","st":[65,960,3],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord"]},
"group#78b0596448771dca2ae3d967a726870815913b8648ff43b3592093838a9559ba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78b0596448771dca2ae3d967a726870815913b8648ff43b3592093838a9559ba","st":[0,480,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/$defs/DnsRecord/properties/data/items"]},
"group#eafbee3ce8380af706f8157d22c95bcf83e6c7a2ba37a60fe3afb15107d2c0ec":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eafbee3ce8380af706f8157d22c95bcf83e6c7a2ba37a60fe3afb15107d2c0ec","st":[30,890,3],"unstructured":"no","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/flags"]},
"group#f2014b43f780dc7c325291de1e31ee76c74fe24b90bb12333db92ce1bd697558":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_4","chunk_sha256":"e0e6c7b8bd867d865b858575c9371595b450b747f1a70801f16fe46808f264d0","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"f2014b43f780dc7c325291de1e31ee76c74fe24b90bb12333db92ce1bd697558","st":[3,850,3],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records"]},
"group#a8903b7f1bd34709578caa00834587dbecce5c9619b32790f8e875a0a36f5894":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"a8903b7f1bd34709578caa00834587dbecce5c9619b32790f8e875a0a36f5894","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve_record#/methods/resolve_record/returns/properties/records/items"]},
"group#d35e11e784dfbfd0e162f80d79b6f155dd50fc0836b3874be2d9747e7b5156bb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d35e11e784dfbfd0e162f80d79b6f155dd50fc0836b3874be2d9747e7b5156bb","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args"]},
"group#17af514cd025873fd5e117c008367ec01f7f4fde3cd6716c784f245e05c147a3":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_3","chunk_sha256":"ead51ff36a829a034bfa59ec6e8f282ddc1a3ff6d34d0d6167f9e7982711b116","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"17af514cd025873fd5e117c008367ec01f7f4fde3cd6716c784f245e05c147a3","st":[16,940,3],"unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/domain"]},
"group#4eefd5441240853ba6a25472fd95ca4e6ed85d712ff78eeefb75ada7406b85a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4eefd5441240853ba6a25472fd95ca4e6ed85d712ff78eeefb75ada7406b85a3","st":[30,520,3],"unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/family"]},
"group#12cd0d9558b641a3193c534af2fa6d45cdcb1871cd60c0c9b25ecf51287b0a3b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"12cd0d9558b641a3193c534af2fa6d45cdcb1871cd60c0c9b25ecf51287b0a3b","st":[30,890,3],"unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/flags"]},
"group#59a1d18ce39498163235b474f3a8a3755d9c797c1d18c0152bcd198c81ca4c5f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59a1d18ce39498163235b474f3a8a3755d9c797c1d18c0152bcd198c81ca4c5f","st":[29,650,3],"unstructured":"no","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/ifindex"]},
"group#dffe42e0e44d5c6734926dad71893f34ed24a33f41cae63ea0d5a3d9856d693f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dffe42e0e44d5c6734926dad71893f34ed24a33f41cae63ea0d5a3d9856d693f","st":[66,250,3],"unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/name"]},
"group#d19c6c3f208d07f3c15293f84e878e3974c205c7b5766f1a570065eee4c6dcc4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d19c6c3f208d07f3c15293f84e878e3974c205c7b5766f1a570065eee4c6dcc4","st":[19,650,3],"unstructured":"yes","targets":["method_input:resolve_service#/methods/resolve_service/args/properties/type"]},
"group#6af22c4071fde66e253944730c62ec2fc5feeb3a7eb642d675c38bd848855ad9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6af22c4071fde66e253944730c62ec2fc5feeb3a7eb642d675c38bd848855ad9","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns"]},
"group#808582ebd8985cc5c278d2b88202b295c2b56dce93ba22bafaaa7461db202cdf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"808582ebd8985cc5c278d2b88202b295c2b56dce93ba22bafaaa7461db202cdf","st":[65,960,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord"]},
"group#5d6295f710ab5d5247ecae9d2db93cfd37793c81596f00a24131365bb6e3340c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5d6295f710ab5d5247ecae9d2db93cfd37793c81596f00a24131365bb6e3340c","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/$defs/DnsServiceRecord/properties/addresses/items"]},
"group#b7fbdcd47e45673034a2e5a43a22f8136058f40325b7034ded0ea79871affd91":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7fbdcd47e45673034a2e5a43a22f8136058f40325b7034ded0ea79871affd91","st":[16,980,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_domain"]},
"group#19cb1242cc37811a9f905146b824347664d10d9fe16bc18bafab1eaa3f7f656e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,1000],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19cb1242cc37811a9f905146b824347664d10d9fe16bc18bafab1eaa3f7f656e","st":[28,500,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_name"]},
"group#82267a42729c4673498bde7560b16d52e6b8a914dae106060782f8c2fd741b2b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82267a42729c4673498bde7560b16d52e6b8a914dae106060782f8c2fd741b2b","st":[19,720,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/canonical_type"]},
"group#e42067656a7f03822696faf8d66a38c58ed43238af8a2df646a88a13aef4546e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e42067656a7f03822696faf8d66a38c58ed43238af8a2df646a88a13aef4546e","st":[30,990,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/flags"]},
"group#1043c5b24f63793e4f7c4679ffb1afce39d649b636df2ff33b60b2b971d35f71":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_e257331d6af5b74bc53cae6b_structured-v3_2","chunk_sha256":"a100c9a98a8a5864e69b92156942781ca3662bf62614a25f26ce7ac3c8c8b344","source_sha256":"2dea0f14e252eeedaf4f70bc4d14b60de6155ec50305ca9b95afdb7f4ffee0d4","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/validations/docs/adr/0011-dns-validation.md","version_id":"ver_e257331d6af5b74bc53cae6b"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"1043c5b24f63793e4f7c4679ffb1afce39d649b636df2ff33b60b2b971d35f71","st":[3,960,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data"]},
"group#ea3562c54b889c5fdf3c093b8b673dcd2c750057e5854fe80a5e29227d495f4a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea3562c54b889c5fdf3c093b8b673dcd2c750057e5854fe80a5e29227d495f4a","st":[59,1000,2],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/srv_data/items"]},
"group#93a48464fdd2308d5c64bc003c2aaff1552a68cead2e9bfc08b95cf32745ecce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93a48464fdd2308d5c64bc003c2aaff1552a68cead2e9bfc08b95cf32745ecce","st":[3,980,3],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data"]},
"group#9a6983be3313d8b70438ffdb68bac7ee13bca36788e65ed0d2e92f52b69c0ddb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9a6983be3313d8b70438ffdb68bac7ee13bca36788e65ed0d2e92f52b69c0ddb","st":[3,1000,2],"unstructured":"yes","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items"]},
"group#f015b6beab6de55f2af360431c8e99b9737da512a76261e48384ba32d3bc1688":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f015b6beab6de55f2af360431c8e99b9737da512a76261e48384ba32d3bc1688","st":[30,930,3],"unstructured":"no","targets":["method_result:resolve_service#/methods/resolve_service/returns/properties/txt_data/items/items"]},
"group#d9b014a16014a8dbf341178b5c76c211fd6187934773d6dfa72ccf4b52f4ce71":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d9b014a16014a8dbf341178b5c76c211fd6187934773d6dfa72ccf4b52f4ce71","st":[65,1000,2],"unstructured":"yes","targets":["method_input:revert_link#/methods/revert_link/args"]},
"group#fdb831e94add33061db7fd381ef177a1bdeb0bd892a7c12216bc39a052cd38cf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdb831e94add33061db7fd381ef177a1bdeb0bd892a7c12216bc39a052cd38cf","st":[29,650,3],"unstructured":"no","targets":["method_input:revert_link#/methods/revert_link/args/properties/ifindex"]},
"group#b9b188b1e8afd659473ac8bdda68f20c161b9864f3b0d92fab2442ad0e4ec339":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b9b188b1e8afd659473ac8bdda68f20c161b9864f3b0d92fab2442ad0e4ec339","st":[65,1000,2],"unstructured":"yes","targets":["method_result:revert_link#/methods/revert_link/returns"]},
"group#8b8af52afb2378d273f5030e556ad4cb2c4517eb27d7598a54e4eae75547bdcb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8b8af52afb2378d273f5030e556ad4cb2c4517eb27d7598a54e4eae75547bdcb","st":[64,830,3],"unstructured":"yes","targets":["method_result:revert_link#/methods/revert_link/returns/properties/disposition"]},
"group#06719fef435fb4ce5a3b5b83d7d2abdc1217d7b518939bdd54b899b810a0fdee":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"06719fef435fb4ce5a3b5b83d7d2abdc1217d7b518939bdd54b899b810a0fdee","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args"]},
"group#a5e166a26b8603d96cba2c154f18cadbbb34ecd87c9bc5d93284d822bc58a1ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5e166a26b8603d96cba2c154f18cadbbb34ecd87c9bc5d93284d822bc58a1ef","st":[1,1000,3],"unstructured":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/enable"]},
"group#db413f4c6e0f4851475e5fdd0bb927cab1d4f57985e9ccf6c0182d71b7117a33":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db413f4c6e0f4851475e5fdd0bb927cab1d4f57985e9ccf6c0182d71b7117a33","st":[29,630,3],"unstructured":"no","targets":["method_input:set_link_default_route#/methods/set_link_default_route/args/properties/ifindex"]},
"group#430ab30bfb236d06deb158cba4776f62be7a798e34240ef5a01f17a906ff0055":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"430ab30bfb236d06deb158cba4776f62be7a798e34240ef5a01f17a906ff0055","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns"]},
"group#9e4918ab0025d6e66f58e6f4aba050557e62de692661d7c7dbcd2458e8fc40a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9e4918ab0025d6e66f58e6f4aba050557e62de692661d7c7dbcd2458e8fc40a3","st":[64,800,3],"unstructured":"yes","targets":["method_result:set_link_default_route#/methods/set_link_default_route/returns/properties/disposition"]},
"group#f66ceebc5499b6bca9d334b5d1518a69d46af7caaee99268f352984dab288f8a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f66ceebc5499b6bca9d334b5d1518a69d46af7caaee99268f352984dab288f8a","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args"]},
"group#254ecf57911b2e0cb367be659e98fe9a71a5df27c54e25c7837672ab2e75e9a2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"254ecf57911b2e0cb367be659e98fe9a71a5df27c54e25c7837672ab2e75e9a2","st":[3,840,3],"unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses"]},
"group#b16e80b9f01acc9201906c20a7143bf90548fbbb203a2c7fdc429db13fc92ff9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b16e80b9f01acc9201906c20a7143bf90548fbbb203a2c7fdc429db13fc92ff9","st":[3,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items"]},
"group#908160819e8cea63ec3d5e9840e854a65bc60bde1bcc0ced02e11ef1cdd94182":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"908160819e8cea63ec3d5e9840e854a65bc60bde1bcc0ced02e11ef1cdd94182","st":[39,470,3],"unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/0"]},
"group#3a7dd513e730402358269d4308b93785e53300516d410bbd5778eaeb1c72d5b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a7dd513e730402358269d4308b93785e53300516d410bbd5778eaeb1c72d5b5","st":[3,1000,2],"unstructured":"unresolved","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1"]},
"group#619d39f037ed68f137e5271a8b24a72a49b31351a1e68ef459d7d5ec74788ab7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"619d39f037ed68f137e5271a8b24a72a49b31351a1e68ef459d7d5ec74788ab7","st":[30,460,3],"unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/addresses/items/prefixItems/1/items"]},
"group#624939a48bfa51b19cb41fb832bb456a2b0f4694356e23b941be3c98bed39e7f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"624939a48bfa51b19cb41fb832bb456a2b0f4694356e23b941be3c98bed39e7f","st":[29,720,3],"unstructured":"no","targets":["method_input:set_link_dns#/methods/set_link_dns/args/properties/ifindex"]},
"group#05e5b855173d34404befad75591c38c4a1ea8154a2126ae42968280b6200cac3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"05e5b855173d34404befad75591c38c4a1ea8154a2126ae42968280b6200cac3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dns#/methods/set_link_dns/returns"]},
"group#696dd01b33ccade6f30a265f6a59de364019d2cf5da78526b3fdac605c10155c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"696dd01b33ccade6f30a265f6a59de364019d2cf5da78526b3fdac605c10155c","st":[64,840,3],"unstructured":"yes","targets":["method_result:set_link_dns#/methods/set_link_dns/returns/properties/disposition"]},
"group#545b8cab0b5888cbc96dea2a82f2953f6033f0b523b26dcd210926535103ccc2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"545b8cab0b5888cbc96dea2a82f2953f6033f0b523b26dcd210926535103ccc2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args"]},
"group#38eb8c25f2efe90387cf3c140979b40a0d68511c8934e24f9c32554e1fa1194a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38eb8c25f2efe90387cf3c140979b40a0d68511c8934e24f9c32554e1fa1194a","st":[3,890,3],"unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses"]},
"group#9dea4ed3a1e5b4f97ff63c4aae32c6127ec6d232284921be2f0acac678ada22a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9dea4ed3a1e5b4f97ff63c4aae32c6127ec6d232284921be2f0acac678ada22a","st":[3,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items"]},
"group#362b76179bc036cebe0e43e7e80b9c64977a4e45b0514803a598d7c7e0d05035":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"362b76179bc036cebe0e43e7e80b9c64977a4e45b0514803a598d7c7e0d05035","st":[30,540,3],"unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/0"]},
"group#6102fd418e015822062a996edc83ea059a26efdbb11ac1448d794cba6b42e837":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6102fd418e015822062a996edc83ea059a26efdbb11ac1448d794cba6b42e837","st":[3,1000,2],"unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1"]},
"group#716f0a6b503c253b95ed11447664d9f22c4764e9ecd84b88a6c960a6e5afdb4c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"716f0a6b503c253b95ed11447664d9f22c4764e9ecd84b88a6c960a6e5afdb4c","st":[31,480,3],"unstructured":"no","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/1/items"]},
"group#8c9e626aaadcecd711cdbc601cb3cadde716e7d68e27479f838bb72c48fc4f94":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c9e626aaadcecd711cdbc601cb3cadde716e7d68e27479f838bb72c48fc4f94","st":[39,670,3],"unstructured":"unresolved","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/2"]},
"group#b05425266724e85d0378d263d98089dec44bbee145d6d39a516c43f726f12185":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b05425266724e85d0378d263d98089dec44bbee145d6d39a516c43f726f12185","st":[66,340,3],"unstructured":"yes","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/addresses/items/prefixItems/3"]},
"group#0e5398ea0fe54c4f97445cfbfa03f84215dcee49770c09784e99f1f5646e9e30":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e5398ea0fe54c4f97445cfbfa03f84215dcee49770c09784e99f1f5646e9e30","st":[29,830,3],"unstructured":"no","targets":["method_input:set_link_dns_ex#/methods/set_link_dns_ex/args/properties/ifindex"]},
"group#b84daf87533d70733a24ff8f537bf506f487a7b9353d15de76884cb7ab26b922":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b84daf87533d70733a24ff8f537bf506f487a7b9353d15de76884cb7ab26b922","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns"]},
"group#295e529f6e4abc06ba2511fc88dbafd151d6c9fa0a29177d66b3bc5dcef78fdc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"295e529f6e4abc06ba2511fc88dbafd151d6c9fa0a29177d66b3bc5dcef78fdc","st":[64,830,3],"unstructured":"yes","targets":["method_result:set_link_dns_ex#/methods/set_link_dns_ex/returns/properties/disposition"]},
"group#8f7bfd1004444a37398c92d25a2868e98932c7efe32c1921a5dfa916c9be4780":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f7bfd1004444a37398c92d25a2868e98932c7efe32c1921a5dfa916c9be4780","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args"]},
"group#4d4566a14101785eb566b383a80b35a5ebdae15cad6b0d83acedd31083e8e881":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d4566a14101785eb566b383a80b35a5ebdae15cad6b0d83acedd31083e8e881","st":[29,850,3],"unstructured":"no","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/ifindex"]},
"group#5ff1f102de999be34067dc8e6598b64e447165846140a845230b94e190e2d0ab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ff1f102de999be34067dc8e6598b64e447165846140a845230b94e190e2d0ab","st":[19,490,3],"unstructured":"yes","targets":["method_input:set_link_dns_over_tls#/methods/set_link_dns_over_tls/args/properties/mode"]},
"group#4a69d7de4cc7bba66dc8f0fbfc4f5eb0b7d2b9d794466fc9e052558ec89541eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a69d7de4cc7bba66dc8f0fbfc4f5eb0b7d2b9d794466fc9e052558ec89541eb","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns"]},
"group#f5d2f99e750c58473138e68f7e28af28c5867769019ffc1a98ef4a71f18d49a8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f5d2f99e750c58473138e68f7e28af28c5867769019ffc1a98ef4a71f18d49a8","st":[64,840,3],"unstructured":"yes","targets":["method_result:set_link_dns_over_tls#/methods/set_link_dns_over_tls/returns/properties/disposition"]},
"group#19b391d9f2d1e6fa52e193501dac9e59ac4e2221862d9275233d7f260bc52bb5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"19b391d9f2d1e6fa52e193501dac9e59ac4e2221862d9275233d7f260bc52bb5","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args"]},
"group#9144dc4148f403bc9112d7b9774d18129a9f23fbb2b7415fa44be6a082fa387f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9144dc4148f403bc9112d7b9774d18129a9f23fbb2b7415fa44be6a082fa387f","st":[29,830,3],"unstructured":"no","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/ifindex"]},
"group#122a8894672f070464ae51ac9a4005dee8d9c625d010c0a58f0a0640091884b9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"122a8894672f070464ae51ac9a4005dee8d9c625d010c0a58f0a0640091884b9","st":[19,570,3],"unstructured":"yes","targets":["method_input:set_link_dnssec#/methods/set_link_dnssec/args/properties/mode"]},
"group#6d6e065505bf208082e9738ee4f03afcf1e68ba8bf7850817400245029573551":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6d6e065505bf208082e9738ee4f03afcf1e68ba8bf7850817400245029573551","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns"]},
"group#baad80ca76e3716a9fc3bd84c91c99513ad9e2d34ac5aed60160c28586549c60":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"baad80ca76e3716a9fc3bd84c91c99513ad9e2d34ac5aed60160c28586549c60","st":[64,860,3],"unstructured":"yes","targets":["method_result:set_link_dnssec#/methods/set_link_dnssec/returns/properties/disposition"]},
"group#d753f02b4938ceaf49759bd755645c1c34ad1688988c58f78acd3d2333804974":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d753f02b4938ceaf49759bd755645c1c34ad1688988c58f78acd3d2333804974","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args"]},
"group#d96fb5aa3e0ceb93d69b43885c5be688197b6c9d9359c6dc2e23fe28c2a61100":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d96fb5aa3e0ceb93d69b43885c5be688197b6c9d9359c6dc2e23fe28c2a61100","st":[29,760,3],"unstructured":"unresolved","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/ifindex"]},
"group#4f0302233012228677dc6f56a5256e697a4904d68139ae668bf3874bbf3fc241":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f0302233012228677dc6f56a5256e697a4904d68139ae668bf3874bbf3fc241","st":[3,820,3],"unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names"]},
"group#f6116884abb3e1e883ed5e0d0ce0e06efcd16f8082941c3abb967f22a3a7bedf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6116884abb3e1e883ed5e0d0ce0e06efcd16f8082941c3abb967f22a3a7bedf","st":[16,670,3],"unstructured":"yes","targets":["method_input:set_link_dnssec_nta#/methods/set_link_dnssec_nta/args/properties/names/items"]},
"group#9f8c227c9172d40e11c37be1ad38117c4be233bbcd825b677f6813c18762d128":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f8c227c9172d40e11c37be1ad38117c4be233bbcd825b677f6813c18762d128","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns"]},
"group#3216dce2d30065f17ef443f5c0d618a5c644eac82a699c2cc6217812248002a6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3216dce2d30065f17ef443f5c0d618a5c644eac82a699c2cc6217812248002a6","st":[64,870,3],"unstructured":"yes","targets":["method_result:set_link_dnssec_nta#/methods/set_link_dnssec_nta/returns/properties/disposition"]},
"group#7048ce95ad1524fd0de63a490317e0a79a6d290e777389914e950a8c573dfb58":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7048ce95ad1524fd0de63a490317e0a79a6d290e777389914e950a8c573dfb58","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args"]},
"group#1aeb4b7a50c705805f90b335ed594ac49d5900787bb976859ff4e6c32e08dab2":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_7c169b5c02a50e83b377b54e_structured-v3_2","chunk_sha256":"60bbb04aa0d148a51e18dbf2d548313433eced3234dcd52eaf3276959e6b40d3","source_sha256":"c4d9dd6993bb74838ad9f5ddc6c891395228102d4f743ea1bf48f99ffb814590","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-20.md","version_id":"ver_7c169b5c02a50e83b377b54e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":670,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1aeb4b7a50c705805f90b335ed594ac49d5900787bb976859ff4e6c32e08dab2","st":[3,870,3],"unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains"]},
"group#6700a6bf68c533336b5a926a0854f6c268dae9f914ec77038137f73ad0a5932b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6700a6bf68c533336b5a926a0854f6c268dae9f914ec77038137f73ad0a5932b","st":[3,1000,2],"unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items"]},
"group#1cdfd51ff58000e8da839974e4a65a2fcf200c5c5a5664e9da401426b4c67995":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cdfd51ff58000e8da839974e4a65a2fcf200c5c5a5664e9da401426b4c67995","st":[16,750,3],"unstructured":"yes","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/0"]},
"group#8b4661e0860605b3b581b69f0f49b007bbb3d5f73af5986f3ebb4224effe469f":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_2513","chunk_sha256":"5f3066b3d0a93a320aa357bc066103b7fe8568218003458261a720045382bc5c","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8b4661e0860605b3b581b69f0f49b007bbb3d5f73af5986f3ebb4224effe469f","st":[1,960,3],"unstructured":"no","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/domains/items/prefixItems/1"]},
"group#ce2b06bfa98560183e67f0c43fad8a84e957591e26d6908e6bccdfcac313e3db":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce2b06bfa98560183e67f0c43fad8a84e957591e26d6908e6bccdfcac313e3db","st":[29,750,3],"unstructured":"unresolved","targets":["method_input:set_link_domains#/methods/set_link_domains/args/properties/ifindex"]},
"group#c95a6737a7bbde8d537a799ef42260922a27f03b5a5b29881a0b06789f11e801":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c95a6737a7bbde8d537a799ef42260922a27f03b5a5b29881a0b06789f11e801","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_domains#/methods/set_link_domains/returns"]},
"group#320654bb26c1a6ab61cad5d0d6aaee83ae1cd268f0f7c8058929870193299e45":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"320654bb26c1a6ab61cad5d0d6aaee83ae1cd268f0f7c8058929870193299e45","st":[64,860,3],"unstructured":"yes","targets":["method_result:set_link_domains#/methods/set_link_domains/returns/properties/disposition"]},
"group#bbc3ad25c1374d63d8a6e81edb664c033011af492cfbd77dfe6bb7e0ea1b8422":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bbc3ad25c1374d63d8a6e81edb664c033011af492cfbd77dfe6bb7e0ea1b8422","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args"]},
"group#78ef5e9ba35d329698607f2558ef431592444540718b86f0d2979a88d667eec1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78ef5e9ba35d329698607f2558ef431592444540718b86f0d2979a88d667eec1","st":[29,790,3],"unstructured":"no","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/ifindex"]},
"group#a1870b1dc1db59369e5bbeb1a0496106745170b6529c53d940c58efcfda1c522":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a1870b1dc1db59369e5bbeb1a0496106745170b6529c53d940c58efcfda1c522","st":[19,490,3],"unstructured":"yes","targets":["method_input:set_link_llmnr#/methods/set_link_llmnr/args/properties/mode"]},
"group#df7b69962994b887e7b8101861559c3f7d3ec02a38205a506ddf55f3e00ab071":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df7b69962994b887e7b8101861559c3f7d3ec02a38205a506ddf55f3e00ab071","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns"]},
"group#44db29bcb13130e1a8784f81c11a10f60e85b024df7f8c06c34bd66783a599be":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"44db29bcb13130e1a8784f81c11a10f60e85b024df7f8c06c34bd66783a599be","st":[64,830,3],"unstructured":"yes","targets":["method_result:set_link_llmnr#/methods/set_link_llmnr/returns/properties/disposition"]},
"group#f6a6f0e84f7bfdc3288c49075c8b56b765b846352a0c8e4fb747202fb6d05951":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f6a6f0e84f7bfdc3288c49075c8b56b765b846352a0c8e4fb747202fb6d05951","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args"]},
"group#adef8960fcfd19c3ef3c9e01860d9944d605e64e7dafd96f8e322a5c663bfc74":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"adef8960fcfd19c3ef3c9e01860d9944d605e64e7dafd96f8e322a5c663bfc74","st":[29,830,3],"unstructured":"no","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/ifindex"]},
"group#ce7a1d8a7bb6c082ca2d0545dea308ad2bffc173cfbe95d3bcb0ab784b5a498b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ce7a1d8a7bb6c082ca2d0545dea308ad2bffc173cfbe95d3bcb0ab784b5a498b","st":[19,490,3],"unstructured":"yes","targets":["method_input:set_link_multicast_dns#/methods/set_link_multicast_dns/args/properties/mode"]},
"group#f3653c6593a1103e67ad6ebf1958b95ba1fb73b4a3da6bb1055eb924e2d49800":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f3653c6593a1103e67ad6ebf1958b95ba1fb73b4a3da6bb1055eb924e2d49800","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns"]},
"group#830c1055231419021e799d1d9b766faac8ef5c7159b3321d5be46914d57f01a5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"830c1055231419021e799d1d9b766faac8ef5c7159b3321d5be46914d57f01a5","st":[64,820,3],"unstructured":"yes","targets":["method_result:set_link_multicast_dns#/methods/set_link_multicast_dns/returns/properties/disposition"]},
"group#6ae7ceea4dd037d22c5c59c8cb4109e9e23935004b669eb4fb1e9e73f850039c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6ae7ceea4dd037d22c5c59c8cb4109e9e23935004b669eb4fb1e9e73f850039c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:unregister_service#/methods/unregister_service/args"]},
"group#3420b48c8cd57733b2295ec9065cd6a1be323957937b770e89c99dd9000935a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3420b48c8cd57733b2295ec9065cd6a1be323957937b770e89c99dd9000935a3","st":[57,360,3],"unstructured":"yes","targets":["method_input:unregister_service#/methods/unregister_service/args/properties/service_path"]},
"group#e4e2d13a6de1661c1941217a90625fbd2903e8f84097802697cc25d818ace6f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4e2d13a6de1661c1941217a90625fbd2903e8f84097802697cc25d818ace6f3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:unregister_service#/methods/unregister_service/returns"]},
"group#ba60261a77ee1000c5c582c5676b662fe66861edb0ab20274591b72aeb8b9cc1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ba60261a77ee1000c5c582c5676b662fe66861edb0ab20274591b72aeb8b9cc1","st":[64,840,3],"unstructured":"yes","targets":["method_result:unregister_service#/methods/unregister_service/returns/properties/disposition"]}
}"####,
    }
}
// End source-owned Jev field context.
