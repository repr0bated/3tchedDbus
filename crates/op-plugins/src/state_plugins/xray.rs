use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

use super::xray_config_types::{
    APIConfig, DNSConfig, PolicyConfig, XrayInboundProtocolCatalog, XrayOutboundProtocolCatalog,
};

/// Xray proxy configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.xray.config.schema@v1"))]
pub struct XrayConfig {
    /// Whether the xray proxy is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.xray.config.enabled@v1"))]
    pub enabled: bool,
    /// Xray socket tag/port name.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.xray.config.socket-port@v1"))]
    pub socket_port: String,
    /// Path to the xray JSON config.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.xray.config.config-path@v1"))]
    pub config_path: String,
    /// Xray commander API block (`api`), including HandlerService for runtime mutations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.xray.config.api@v1"))]
    pub api: Option<APIConfig>,
    /// Xray DNS block (`dns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.xray.config.dns@v1"))]
    pub dns: Option<DNSConfig>,
    /// Xray policy block (`policy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.xray.config.policy@v1"))]
    pub policy: Option<PolicyConfig>,
    /// Reference catalog of every inbound-protocol settings shape xray-core defines (dokodemo/http/socks/vmess/vless/trojan/shadowsocks/freedom).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.xray.config.inbound-protocols@v1"))]
    pub inbound_protocols: XrayInboundProtocolCatalog,
    /// Reference catalog of every outbound-protocol settings shape xray-core defines (blackhole/freedom/http/socks/vmess/vless/trojan/shadowsocks).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.xray.config.outbound-protocols@v1"))]
    pub outbound_protocols: XrayOutboundProtocolCatalog,
}

impl Default for XrayConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            socket_port: "gbr_xray".to_string(),
            config_path: "/etc/xray/xray_config.json".to_string(),
            api: None,
            dns: None,
            policy: None,
            inbound_protocols: XrayInboundProtocolCatalog::default(),
            outbound_protocols: XrayOutboundProtocolCatalog::default(),
        }
    }
}

/// Runtime state of the xray plugin.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.xray.schema@v1"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct XrayState {
    /// Software identifier.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.xray.software@v1"))]
    pub software: String,
    /// Software version.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.xray.version@v1"))]
    pub version: String,
    /// Runtime dependencies.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.xray.dependencies@v1"))]
    pub dependencies: Vec<String>,
    /// OSCAL subid registry source path.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.xray.oscal-source@v1"))]
    pub oscal_source: Option<String>,
    /// Xray configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.xray.config@v1"))]
    pub config: XrayConfig,
    /// Whether an xray process is currently running (host-native).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.xray.running@v1"))]
    pub running: bool,
    /// MCP tool definitions exposed by this plugin.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.xray.tools@v1"))]
    pub tools: serde_json::Value,
}

impl Default for XrayState {
    fn default() -> Self {
        Self {
            software: "xray-core".to_string(),
            version: "1.0.0".to_string(),
            dependencies: vec!["incus".to_string()],
            oscal_source: Some("/org/opdbus/v1/plugins/oscal_subid_registry".to_string()),
            config: XrayConfig::default(),
            running: false,
            tools: serde_json::json!([
                {
                    "name": "xray.run",
                    "description": "Run the Xray daemon",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "config": {
                                "type": "string",
                                "description": "The path to the config file"
                            }
                        },
                        "required": ["config"]
                    }
                }
            ]),
        }
    }
}

/// Find running `xray` process PIDs by scanning `/proc` directly — no
/// `pgrep`/`pkill` subprocess spawning (CLAUDE.md: no `Command::new(...)`
/// subprocesses in plugin/service code).
fn find_xray_pids() -> Vec<nix::unistd::Pid> {
    let mut pids = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let comm_path = entry.path().join("comm");
        if let Ok(comm) = std::fs::read_to_string(&comm_path) {
            if comm.trim() == "xray" {
                pids.push(nix::unistd::Pid::from_raw(pid));
            }
        }
    }
    pids
}

/// Is an xray process currently running on the host?
fn xray_running() -> bool {
    !find_xray_pids().is_empty()
}

pub struct XrayPlugin {
    config: XrayConfig,
}

impl XrayPlugin {
    pub fn new(config: XrayConfig) -> Self {
        Self { config }
    }
    pub(crate) fn current_state() -> XrayState {
        XrayState {
            software: "xray-core".to_string(),
            version: "1.0.0".to_string(),
            dependencies: vec!["incus".to_string()],
            oscal_source: Some("/org/opdbus/v1/plugins/oscal_subid_registry".to_string()),
            config: XrayConfig::default(),
            running: false,
            tools: serde_json::json!([
                {
                    "name": "xray.run",
                    "description": "Run the Xray daemon",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "config": {
                                "type": "string",
                                "description": "The path to the config file"
                            }
                        },
                        "required": ["config"]
                    }
                }
            ]),
        }
    }
}

#[async_trait]
impl StatePlugin for XrayPlugin {
    fn name(&self) -> &'static str {
        "xray"
    }

    fn version(&self) -> &str {
        "4.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        let mut schema = xray_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "xray.read")))
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: op_state::DiffMetadata {
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs() as i64,
                current_hash: "".to_string(),
                desired_hash: "".to_string(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        // xray control point (the ONLY projectable tree: /org/opdbus/v1/plugins/xray).
        // Host-native lifecycle — no out-of-tree `opdbus.v1.Xray` daemon.
        let mut changes = Vec::new();
        let mut errors = Vec::new();
        let pids = find_xray_pids();
        if self.config.enabled {
            // Reload (SIGHUP) so a running xray re-reads its config; if none is
            // running, the container's own supervisor (systemd, inside the
            // `xray` container) is responsible for starting it.
            if pids.is_empty() {
                changes.push("xray not running; supervisor starts it".to_string());
            } else {
                for pid in pids {
                    match nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGHUP) {
                        Ok(()) => changes.push(format!("xray reloaded (SIGHUP, pid {pid})")),
                        Err(e) => errors.push(format!("xray reload failed (pid {pid}): {e}")),
                    }
                }
            }
        } else if pids.is_empty() {
            changes.push("xray already stopped".to_string());
        } else {
            for pid in pids {
                match nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM) {
                    Ok(()) => changes.push(format!("xray stopped (pid {pid})")),
                    Err(e) => errors.push(format!("xray stop failed (pid {pid}): {e}")),
                }
            }
        }
        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied: changes,
            errors,
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<op_state::Checkpoint> {
        Err(anyhow::anyhow!(
            "Checkpoints not supported by xray schema plugin"
        ))
    }

    async fn rollback(&self, _checkpoint: &op_state::Checkpoint) -> Result<()> {
        Err(anyhow::anyhow!(
            "Rollbacks not supported by xray schema plugin"
        ))
    }
}

/// Derived `xray` schema from the typed [`XrayState`] struct via schemars.
pub(crate) fn xray_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(XrayState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "xray",
        "4.0.0",
        "Xray proxy state and execution schema",
        &root,
    );
    let state = simd_json::serde::to_owned_value(&XrayState::default())
        .expect("XrayState default serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &state);

    use op_state_store::SideEffect;

    // Backed by a real dispatcher (op-grpc-bridge's dispatch_xray_method):
    // xray-core StatsService.GetStats over the commander API socket.
    schema.methods.insert(
        "get_stats".to_string(),
        method_decl_from_schemars_with_output::<StatsInput, GetStatsOutput>(
            "get_stats",
            SideEffect::Read,
            true,
            "xray.read",
            "obs.software.plugin.xray.stats.get@v1",
        ),
    );
    // v4 retires restart and the three tracing declarations: the pinned
    // xray-core Commander protocol has no corresponding operations. Do not
    // advertise a lifecycle or trace API until its real owner is integrated.
    // Native xray-core HandlerService operations. These mutate the running
    // process only; they do not rewrite or persist its bootstrap JSON config.
    schema.methods.insert(
        "add_user".to_string(),
        method_decl_from_schemars_with_output::<AddUserInput, AddUserOutput>(
            "add_user",
            SideEffect::Mutation,
            false,
            "xray.write",
            "mut.software.plugin.xray.user.add@v1",
        ),
    );
    schema.methods.insert(
        "remove_user".to_string(),
        method_decl_from_schemars_with_output::<RemoveUserInput, RemoveUserOutput>(
            "remove_user",
            SideEffect::Mutation,
            false,
            "xray.write",
            "mut.software.plugin.xray.user.remove@v1",
        ),
    );
    schema.methods.insert(
        "add_inbound".to_string(),
        method_decl_from_schemars_with_output::<AddInboundInput, AddInboundOutput>(
            "add_inbound",
            SideEffect::Mutation,
            false,
            "xray.write",
            "mut.software.plugin.xray.inbound.add@v1",
        ),
    );

    schema.capabilities.insert(
        "xray.read".to_string(),
        CapabilityDecl {
            id: "xray.read".to_string(),
            description: "Grants: get_stats.".to_string(),
        },
    );
    schema.capabilities.insert(
        "xray.write".to_string(),
        CapabilityDecl {
            id: "xray.write".to_string(),
            description: "Grants: add_user, remove_user, add_inbound.".to_string(),
        },
    );

    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;
    use crate::state_plugins::schemars_adapter::schema_diffs;
    use serde_json::Value as JVal;

    fn collect_subids(value: &JVal, out: &mut Vec<String>) {
        if let Some(obj) = value.as_object() {
            if let Some(JVal::String(subid)) = obj.get("x-oscal-subid") {
                out.push(subid.clone());
            }
            for v in obj.values() {
                collect_subids(v, out);
            }
        }
        if let Some(arr) = value.as_array() {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }

    #[test]
    fn policy_level_keys_and_null_values_keep_the_exact_derived_contract() {
        use op_state_store::FieldType;
        let raw = serde_json::to_value(schemars::schema_for!(PolicyConfig)).unwrap();
        let levels = &raw["properties"]["levels"];
        assert!(
            levels.get("$ref").is_none(),
            "explicit inline marker must survive resolution"
        );
        assert!(levels["patternProperties"].is_object());
        assert_eq!(levels["additionalProperties"], serde_json::json!(false));
        let schema = super::super::schemars_adapter::try_plugin_schema_from_json(
            "xray_policy_fixture",
            "3.0.0",
            "policy",
            &raw,
        )
        .unwrap();
        let FieldType::JsonSchema(document) = &schema.fields["levels"].field_type else {
            panic!("exact keyed policy field");
        };
        let captured = serde_json::to_value(document).unwrap();
        assert_eq!(captured["patternProperties"], levels["patternProperties"]);
        assert_eq!(
            captured["additionalProperties"],
            levels["additionalProperties"]
        );
        let valid = serde_json::json!({"levels":{"0":null,"42":{"handshake":4}}});
        schema
            .validate_exact_schema_fields(&simd_json::serde::to_owned_value(&valid).unwrap())
            .unwrap();
        let exported = serde_json::to_value(schema.to_json_schema()).unwrap();
        let validator = jsonschema::validator_for(&exported).unwrap();
        assert!(validator.is_valid(&valid));
        for invalid in [
            serde_json::json!({"levels":{"name":null}}),
            serde_json::json!({"levels":{"-1":null}}),
        ] {
            assert!(!validator.is_valid(&invalid));
            assert!(
                schema
                    .validate_exact_schema_fields(
                        &simd_json::serde::to_owned_value(invalid).unwrap()
                    )
                    .is_err()
            );
        }
        let canonical = xray_schema();
        assert_eq!(
            canonical.version,
            XrayPlugin::new(XrayConfig::default()).version()
        );
        let restored: PluginSchema = simd_json::serde::from_owned_value(
            simd_json::serde::to_owned_value(canonical).unwrap(),
        )
        .unwrap();
        assert_eq!(restored.version, "4.0.0");
    }

    #[test]
    fn method_surface_contains_only_backed_commander_operations() {
        let schema = xray_schema();
        let mut names: Vec<_> = schema.methods.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["add_inbound", "add_user", "get_stats", "remove_user"]
        );
        for retired in ["restart", "start_trace", "end_trace", "record_span"] {
            assert!(
                !schema.capabilities["xray.write"]
                    .description
                    .contains(retired)
            );
        }
    }

    #[test]
    fn all_subids_are_valid() {
        let root = serde_json::to_value(schemars::schema_for!(XrayState))
            .expect("schemars schema serializes to JSON");
        let mut subids = Vec::new();
        collect_subids(&root, &mut subids);
        assert!(!subids.is_empty(), "expected at least one subid");
        for subid in subids {
            assert!(validate_subid(&subid).is_ok(), "invalid subid: {subid}");
        }
    }
}

/// Output for `get_stats`: a single xray-core StatsService counter.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetStatsOutput {
    pub name: String,
    pub value: i64,
}

/// Supported native Xray account and inbound protocols. Other protocol/config
/// variants are not accepted by these methods and must not be silently ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum XrayHandlerProtocol {
    Vless,
    Vmess,
    Trojan,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
pub enum XrayVlessFlow {
    #[default]
    #[serde(rename = "")]
    None,
    #[serde(rename = "xtls-rprx-vision")]
    Vision,
}

/// Credentials are transient method arguments, never projection/config state.
/// This type deliberately has no Debug implementation exposing credentials.
#[derive(Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
pub enum XrayHandlerAccount {
    Vless {
        /// Account UUID, validated and normalized before the native RPC.
        #[schemars(length(min = 1, max = 64))]
        id: String,
        #[serde(default)]
        flow: XrayVlessFlow,
    },
    Vmess {
        #[schemars(length(min = 1, max = 64))]
        id: String,
    },
    Trojan {
        #[schemars(length(min = 1, max = 4096))]
        password: String,
    },
}

#[derive(Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct XrayHandlerUser {
    /// Exact Xray email/user key, unique within the target inbound.
    #[schemars(length(min = 1, max = 320))]
    pub email: String,
    #[serde(default)]
    pub level: u32,
    pub account: XrayHandlerAccount,
}

#[derive(Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddUserInput {
    #[schemars(length(min = 1, max = 256))]
    pub inbound_tag: String,
    pub user: XrayHandlerUser,
}

/// Operation receipt returned after HandlerService accepts the native mutation.
/// It identifies what was applied; it does not claim disk persistence or readback.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddUserOutput {
    pub inbound_tag: String,
    pub email: String,
    pub protocol: XrayHandlerProtocol,
    pub level: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveUserInput {
    #[schemars(length(min = 1, max = 256))]
    pub inbound_tag: String,
    #[schemars(length(min = 1, max = 320))]
    pub email: String,
}

/// Exact target of a completed native RemoveUserOperation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveUserOutput {
    pub inbound_tag: String,
    pub email: String,
}

/// TCP transport only. TLS material is supplied inline for the running handler;
/// certificate/key file paths, REALITY and other transport settings are absent
/// from this contract, so they cannot become an unchecked raw-config bypass.
#[derive(Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "security", rename_all = "snake_case", deny_unknown_fields)]
pub enum XrayInboundTransport {
    /// Explicit plaintext is restricted to a literal loopback IP address.
    LoopbackPlaintext,
    Tls {
        #[schemars(length(min = 1, max = 262144))]
        certificate_pem: String,
        #[schemars(length(min = 1, max = 65536))]
        private_key_pem: String,
        /// ALPN identifiers, each between 1 and 255 UTF-8 bytes.
        #[serde(default)]
        #[schemars(length(max = 16))]
        alpn: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum XrayInboundSecurity {
    LoopbackPlaintext,
    Tls,
}

#[derive(Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddInboundInput {
    #[schemars(length(min = 1, max = 256))]
    pub tag: String,
    /// Literal IPv4/IPv6 listener address; no DNS lookup or filesystem target.
    #[schemars(length(min = 1, max = 45))]
    pub listen_ip: String,
    #[schemars(range(min = 1, max = 65535))]
    pub port: u16,
    pub protocol: XrayHandlerProtocol,
    #[schemars(length(min = 1, max = 1024))]
    pub users: Vec<XrayHandlerUser>,
    pub transport: XrayInboundTransport,
}

/// Completed runtime AddInbound operation. No credentials are returned and no
/// persistent configuration or independent network probe is implied.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddInboundOutput {
    pub tag: String,
    pub listen_ip: String,
    pub port: u16,
    pub protocol: XrayHandlerProtocol,
    pub user_count: u32,
    pub security: XrayInboundSecurity,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StatsInput {
    pub name: String,
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("xray", |_ctx| std::sync::Arc::new(XrayPlugin::new(XrayConfig::default())))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "xray",
        contract_sha256: "9b8a170c450ec01c65c0be06e436ef597147eeef038021a2b07dfdd167df21fc",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"b90ef053e0729154175eff3aeed91ef35c4f8d7cddc1b9de2cfd39337ba089f6"}],"categories":["enumerations_sets_choice","identifiers_references","security_secrets_cryptography","contact_identity","networking_infrastructure_systems","devops_cloud_sre","ai_search_analytics","quantities","temporal_date_time","geospatial_physical_measurement","text_markup_structured_content","observability_audit_governance","coding_vcs_software_architecture"],"types":["enum","uuid","password","tag_list","certificate","private_key","ip_address","port","name","email","count","file_path","feature_flag","duration","hostname","cidr","limit","uri","handle","log_level","version"],"restricted_reasons":["personal","network","secret"],"labels":[
{"run":0,"secret":["yes",940,"contents"],"personal":["yes",190,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_input:add_inbound#/methods/add_inbound/args"]},
{"run":0,"secret":["yes",880,"contents"],"personal":["yes",490,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount"]},
{"run":0,"secret":["yes",680,"contents"],"personal":["yes",440,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/0","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/0"]},
{"run":0,"secret":["no",390,"schema"],"personal":["no",250,"schema"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/0/additionalProperties","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/0/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/0/properties/flow","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/0/properties/flow"]},
{"run":0,"category":1,"type":[1,990],"secret":["yes",980,"panel"],"personal":["yes",280,"owner"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/0/properties/id","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/0/properties/id"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/0/properties/protocol","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/0/properties/protocol"]},
{"run":0,"secret":["yes",610,"contents"],"personal":["yes",440,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/1","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/1"]},
{"run":0,"secret":["no",340,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/1/additionalProperties","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/1/additionalProperties"]},
{"run":0,"category":1,"secret":["yes",720,"tiebreak"],"personal":["yes",200,"owner"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/1/properties/id","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/1/properties/id"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/1/properties/protocol","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/1/properties/protocol"]},
{"run":0,"secret":["yes",680,"contents"],"personal":["no",420,"contents"],"restricted":"yes","reasons":[2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/2","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/2"]},
{"run":0,"secret":["no",320,"schema"],"personal":["no",80,"schema"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/2/additionalProperties","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/2/additionalProperties"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/2/properties/password","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/2/properties/password"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerAccount/oneOf/2/properties/protocol","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerAccount/oneOf/2/properties/protocol"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerProtocol","method_result:add_inbound#/methods/add_inbound/returns/$defs/XrayHandlerProtocol","method_result:add_user#/methods/add_user/returns/$defs/XrayHandlerProtocol"]},
{"run":0,"secret":["yes",380,"contents"],"personal":["yes",680,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerUser","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerUser"]},
{"run":0,"secret":["no",400,"schema"],"personal":["no",260,"schema"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerUser/additionalProperties","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerUser/additionalProperties"]},
{"run":0,"secret":["yes",750,"contents"],"personal":["yes",390,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerUser/properties/account","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerUser/properties/account"]},
{"run":0,"category":3,"secret":["no",40,"panel"],"personal":["yes",690,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerUser/properties/email","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerUser/properties/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayHandlerUser/properties/level","method_input:add_user#/methods/add_user/args/$defs/XrayHandlerUser/properties/level"]},
{"run":0,"secret":["yes",420,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/0"]},
{"run":0,"secret":["no",290,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/0/additionalProperties"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/0/properties/security"]},
{"run":0,"secret":["yes",450,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/1"]},
{"run":0,"secret":["no",220,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/1/additionalProperties"]},
{"run":0,"category":0,"type":[3,920],"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/1/properties/alpn"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/1/properties/alpn/items"]},
{"run":0,"category":4,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/1/properties/certificate_pem"]},
{"run":0,"category":2,"type":[5,1000],"secret":["yes",1000,"panel"],"personal":["no",20,"panel"],"restricted":"yes","reasons":[2],"targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/1/properties/private_key_pem"]},
{"run":0,"category":5,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayInboundTransport/oneOf/1/properties/security"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/$defs/XrayVlessFlow","method_input:add_user#/methods/add_user/args/$defs/XrayVlessFlow"]},
{"run":0,"secret":["no",550,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/additionalProperties"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"yes","reasons":[1],"targets":["method_input:add_inbound#/methods/add_inbound/args/properties/listen_ip"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/properties/port"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/properties/protocol"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:add_inbound#/methods/add_inbound/args/properties/tag"]},
{"run":0,"secret":["yes",20,"contents"],"personal":["no",0,"contents"],"restricted":"yes","reasons":[2],"targets":["method_input:add_inbound#/methods/add_inbound/args/properties/transport"]},
{"run":0,"secret":["yes",970,"contents"],"personal":["yes",670,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_inbound#/methods/add_inbound/args/properties/users"]},
{"run":0,"secret":["yes",870,"contents"],"personal":["yes",710,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_inbound#/methods/add_inbound/args/properties/users/items"]},
{"run":0,"secret":["yes",920,"contents"],"personal":["yes",740,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_user#/methods/add_user/args"]},
{"run":0,"secret":["no",560,"schema"],"personal":["no",360,"schema"],"restricted":"no","targets":["method_input:add_user#/methods/add_user/args/additionalProperties"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:add_user#/methods/add_user/args/properties/inbound_tag"]},
{"run":0,"secret":["yes",850,"contents"],"personal":["yes",690,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_input:add_user#/methods/add_user/args/properties/user"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",520,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:get_stats#/methods/get_stats/args"]},
{"run":0,"category":1,"type":[8,910],"secret":["no",10,"panel"],"personal":["yes",550,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["method_input:get_stats#/methods/get_stats/args/properties/name"]},
{"run":0,"secret":["no",80,"contents"],"personal":["yes",690,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:remove_user#/methods/remove_user/args"]},
{"run":0,"secret":["no",80,"schema"],"personal":["no",340,"schema"],"restricted":"no","targets":["method_input:remove_user#/methods/remove_user/args/additionalProperties"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",10,"panel"],"personal":["yes",870,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:remove_user#/methods/remove_user/args/properties/email"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:remove_user#/methods/remove_user/args/properties/inbound_tag"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:add_inbound#/methods/add_inbound/returns"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:add_inbound#/methods/add_inbound/returns/$defs/XrayInboundSecurity"]},
{"run":0,"secret":["no",230,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:add_inbound#/methods/add_inbound/returns/additionalProperties"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["method_result:add_inbound#/methods/add_inbound/returns/properties/listen_ip"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:add_inbound#/methods/add_inbound/returns/properties/port"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:add_inbound#/methods/add_inbound/returns/properties/protocol"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:add_inbound#/methods/add_inbound/returns/properties/security"]},
{"run":0,"category":1,"type":[8,700],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:add_inbound#/methods/add_inbound/returns/properties/tag"]},
{"run":0,"category":7,"type":[10,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:add_inbound#/methods/add_inbound/returns/properties/user_count"]},
{"run":0,"secret":["no",430,"contents"],"personal":["yes",570,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_user#/methods/add_user/returns"]},
{"run":0,"secret":["no",320,"schema"],"personal":["no",140,"schema"],"restricted":"no","targets":["method_result:add_user#/methods/add_user/returns/additionalProperties"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",20,"panel"],"personal":["yes",800,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:add_user#/methods/add_user/returns/properties/email"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:add_user#/methods/add_user/returns/properties/inbound_tag"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:add_user#/methods/add_user/returns/properties/level"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:add_user#/methods/add_user/returns/properties/protocol"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",170,"contents"],"restricted":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns"]},
{"run":0,"category":1,"type":[8,860],"secret":["no",10,"panel"],"personal":["unresolved",360,"panel"],"restricted":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/name"]},
{"run":0,"category":7,"type":[10,770],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/value"]},
{"run":0,"secret":["no",180,"contents"],"personal":["yes",640,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:remove_user#/methods/remove_user/returns"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_result:remove_user#/methods/remove_user/returns/additionalProperties"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",10,"panel"],"personal":["yes",800,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:remove_user#/methods/remove_user/returns/properties/email"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:remove_user#/methods/remove_user/returns/properties/inbound_tag"]},
{"run":0,"secret":["yes",970,"contents"],"personal":["yes",170,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config"]},
{"run":0,"secret":["no",130,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/api"]},
{"run":0,"category":4,"type":[7,870],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/api/field_type/object/listen"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/api/field_type/object/services"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/api/field_type/object/services/field_type/array"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/api/field_type/object/tag"]},
{"run":0,"category":4,"type":[11,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/config_path"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",10,"model"],"personal":["no",260,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/clientIp"]},
{"run":0,"category":5,"type":[12,700],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/disableCache"]},
{"run":0,"category":5,"type":[12,770],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/disableFallback"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/disableFallbackIfMatch"]},
{"run":0,"category":5,"type":[12,780],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/enableParallelQuery"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/dns/field_type/object/hosts"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/queryStrategy"]},
{"run":0,"category":8,"type":[13,900],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/serveExpiredTTL"]},
{"run":0,"category":5,"type":[12,730],"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/serveStale"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array"]},
{"run":0,"category":4,"type":[6,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/address"]},
{"run":0,"category":4,"type":[6,990],"secret":["no",10,"model"],"personal":["no",100,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/clientIp"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/disableCache"]},
{"run":0,"category":4,"type":[14,990],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/domains"]},
{"run":0,"category":4,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/domains/field_type/array"]},
{"run":0,"category":4,"type":[6,840],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/expectIPs"]},
{"run":0,"category":4,"type":[6,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/expectIPs/field_type/array"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/expectedIPs"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/expectedIPs/field_type/array"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/finalQuery"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/port"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/queryStrategy"]},
{"run":0,"category":8,"type":[13,900],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/serveExpiredTTL"]},
{"run":0,"category":5,"type":[12,720],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/serveStale"]},
{"run":0,"category":5,"type":[12,740],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/skipFallback"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/tag"]},
{"run":0,"category":8,"type":[13,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/timeoutMs"]},
{"run":0,"category":4,"type":[6,990],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/unexpectedIPs"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/dns/field_type/object/servers/field_type/array/object/unexpectedIPs/field_type/array"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/dns/field_type/object/tag"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/dns/field_type/object/useSystemHosts"]},
{"run":0,"category":5,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/enabled"]},
{"run":0,"secret":["yes",150,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/address"]},
{"run":0,"category":4,"type":[15,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/allowedNetwork"]},
{"run":0,"category":5,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/followRedirect"]},
{"run":0,"category":0,"type":[0,770],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/network"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/port"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/portMap"]},
{"run":0,"category":4,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/portMap/field_type/map"]},
{"run":0,"category":4,"type":[7,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/portMap/field_type/map/@key"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/rewriteAddress"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/rewritePort"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/dokodemo_config/field_type/object/userLevel"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/fragment"]},
{"run":0,"category":8,"type":[13,910],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/fragment/field_type/object/interval"]},
{"run":0,"category":9,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/fragment/field_type/object/length"]},
{"run":0,"category":7,"type":[16,800],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/fragment/field_type/object/maxSplit"]},
{"run":0,"category":7,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/fragment/field_type/object/packets"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/domainStrategy"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/finalRules"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array"]},
{"run":0,"category":0,"type":[0,790],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/action"]},
{"run":0,"category":8,"type":[13,890],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/blockDelay"]},
{"run":0,"category":4,"type":[6,860],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/ip"]},
{"run":0,"category":4,"type":[6,820],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/ip/field_type/array"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/network"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/port"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/fragment"]},
{"run":0,"category":8,"type":[13,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/fragment/field_type/object/interval"]},
{"run":0,"category":9,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/fragment/field_type/object/length"]},
{"run":0,"category":7,"type":[16,760],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/fragment/field_type/object/maxSplit"]},
{"run":0,"category":7,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/fragment/field_type/object/packets"]},
{"run":0,"category":4,"type":[6,960],"secret":["no",0,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/ipsBlocked"]},
{"run":0,"category":4,"type":[6,920],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/ipsBlocked/field_type/array"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noise"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noise/field_type/object/applyTo"]},
{"run":0,"category":8,"type":[13,970],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noise/field_type/object/delay"]},
{"run":0,"category":10,"secret":["no",80,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noise/field_type/object/packet"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noise/field_type/object/type"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noises"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array/object/applyTo"]},
{"run":0,"category":8,"type":[13,960],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array/object/delay"]},
{"run":0,"category":10,"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array/object/packet"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array/object/type"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/proxyProtocol"]},
{"run":0,"category":1,"type":[17,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/redirect"]},
{"run":0,"category":0,"type":[0,830],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/targetStrategy"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_config/field_type/object/userLevel"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_final_rule_config"]},
{"run":0,"category":0,"type":[0,800],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/action"]},
{"run":0,"category":8,"type":[13,900],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/blockDelay"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/ip"]},
{"run":0,"category":4,"type":[6,860],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/ip/field_type/array"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/network"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/port"]},
{"run":0,"secret":["yes",700,"contents"],"personal":["yes",120,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_account"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",980,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_account/field_type/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",80,"panel"],"personal":["yes",410,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_account/field_type/object/user"]},
{"run":0,"secret":["yes",240,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,990],"secret":["no",10,"panel"],"personal":["yes",590,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/email"]},
{"run":0,"secret":["unresolved",210,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/headers"]},
{"run":0,"category":10,"secret":["unresolved",420,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/headers/field_type/map"]},
{"run":0,"category":4,"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/headers/field_type/map/@key"]},
{"run":0,"category":11,"type":[19,720],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/level"]},
{"run":0,"category":2,"type":[2,980],"secret":["yes",850,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/pass"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/port"]},
{"run":0,"secret":["yes",140,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/servers"]},
{"run":0,"secret":["yes",190,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array/object/port"]},
{"run":0,"secret":["yes",710,"contents"],"personal":["yes",390,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array/object/users"]},
{"run":0,"secret":["yes",750,"tiebreak"],"personal":["yes",610,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array/object/users/field_type/array"]},
{"run":0,"category":1,"type":[18,950],"secret":["no",90,"model"],"personal":["no",260,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_client_config/field_type/object/user"]},
{"run":0,"secret":["yes",160,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_remote_config"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_remote_config/field_type/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_remote_config/field_type/object/port"]},
{"run":0,"secret":["yes",780,"contents"],"personal":["yes",450,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_remote_config/field_type/object/users"]},
{"run":0,"secret":["yes",850,"tiebreak"],"personal":["yes",680,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_remote_config/field_type/object/users/field_type/array"]},
{"run":0,"secret":["yes",250,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config"]},
{"run":0,"secret":["yes",650,"contents"],"personal":["yes",400,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/accounts"]},
{"run":0,"secret":["yes",810,"contents"],"personal":["yes",700,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/accounts/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",970,"panel"],"personal":["no",60,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/accounts/field_type/array/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",60,"panel"],"personal":["yes",680,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/accounts/field_type/array/object/user"]},
{"run":0,"category":5,"type":[12,750],"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/allowTransparent"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/userLevel"]},
{"run":0,"secret":["yes",700,"contents"],"personal":["yes",650,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/users"]},
{"run":0,"secret":["yes",850,"contents"],"personal":["yes",710,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/users/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",940,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/users/field_type/array/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",60,"panel"],"personal":["yes",750,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/http_server_config/field_type/object/users/field_type/array/object/user"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/noise"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/noise/field_type/object/applyTo"]},
{"run":0,"category":8,"type":[13,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/noise/field_type/object/delay"]},
{"run":0,"category":10,"secret":["no",70,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/noise/field_type/object/packet"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/noise/field_type/object/type"]},
{"run":0,"secret":["yes",870,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,980],"secret":["no",10,"panel"],"personal":["yes",780,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/email"]},
{"run":0,"category":11,"type":[19,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/port"]},
{"run":0,"secret":["yes",220,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers"]},
{"run":0,"secret":["yes",720,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array"]},
{"run":0,"category":4,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/address"]},
{"run":0,"category":3,"type":[9,950],"secret":["no",10,"panel"],"personal":["yes",700,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",20,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/port"]},
{"run":0,"secret":["yes",930,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config"]},
{"run":0,"secret":["yes",570,"contents"],"personal":["yes",360,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients"]},
{"run":0,"secret":["yes",910,"contents"],"personal":["yes",300,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array"]},
{"run":0,"category":4,"type":[6,890],"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/address"]},
{"run":0,"category":3,"type":[9,990],"secret":["no",10,"panel"],"personal":["yes",790,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/level"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/port"]},
{"run":0,"category":3,"type":[9,980],"secret":["no",10,"panel"],"personal":["yes",660,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/email"]},
{"run":0,"category":11,"type":[19,700],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/method"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/network"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",10,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/password"]},
{"run":0,"secret":["yes",730,"contents"],"personal":["yes",330,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users"]},
{"run":0,"secret":["yes",960,"contents"],"personal":["yes",330,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array"]},
{"run":0,"category":4,"type":[6,890],"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/address"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",20,"panel"],"personal":["yes",760,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/port"]},
{"run":0,"secret":["yes",340,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_target"]},
{"run":0,"category":4,"type":[6,700],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/address"]},
{"run":0,"category":3,"type":[9,980],"secret":["no",10,"panel"],"personal":["yes",700,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/email"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",20,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/port"]},
{"run":0,"secret":["yes",940,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_user_config"]},
{"run":0,"category":4,"type":[6,820],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",10,"panel"],"personal":["yes",800,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/level"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/port"]},
{"run":0,"secret":["yes",740,"contents"],"personal":["yes",180,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_account"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_account/field_type/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",100,"panel"],"personal":["yes",460,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_account/field_type/object/user"]},
{"run":0,"secret":["yes",290,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config"]},
{"run":0,"category":4,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,870],"secret":["no",10,"panel"],"personal":["yes",700,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/email"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",970,"panel"],"personal":["no",60,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/pass"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/port"]},
{"run":0,"secret":["yes",100,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/servers"]},
{"run":0,"secret":["yes",250,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array/object/port"]},
{"run":0,"secret":["yes",740,"contents"],"personal":["yes",400,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array/object/users"]},
{"run":0,"secret":["yes",830,"panel"],"personal":["yes",570,"panel"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array/object/users/field_type/array"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",180,"panel"],"personal":["yes",590,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_client_config/field_type/object/user"]},
{"run":0,"secret":["yes",210,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_remote_config"]},
{"run":0,"category":4,"type":[6,710],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_remote_config/field_type/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_remote_config/field_type/object/port"]},
{"run":0,"secret":["yes",760,"contents"],"personal":["yes",400,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_remote_config/field_type/object/users"]},
{"run":0,"secret":["yes",890,"tiebreak"],"personal":["yes",670,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_remote_config/field_type/object/users/field_type/array"]},
{"run":0,"secret":["yes",470,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config"]},
{"run":0,"secret":["yes",650,"contents"],"personal":["yes",400,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/accounts"]},
{"run":0,"secret":["yes",890,"contents"],"personal":["yes",560,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/accounts/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/accounts/field_type/array/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",110,"panel"],"personal":["yes",540,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/accounts/field_type/array/object/user"]},
{"run":0,"category":0,"type":[0,800],"secret":["no",220,"panel"],"personal":["no",40,"panel"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/auth"]},
{"run":0,"category":4,"type":[6,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/ip"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/udp"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/userLevel"]},
{"run":0,"secret":["yes",660,"contents"],"personal":["yes",620,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/users"]},
{"run":0,"secret":["yes",920,"contents"],"personal":["yes",630,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/users/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",60,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/users/field_type/array/object/pass"]},
{"run":0,"category":1,"type":[18,990],"secret":["no",70,"panel"],"personal":["yes",640,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/socks_server_config/field_type/object/users/field_type/array/object/user"]},
{"run":0,"secret":["yes",920,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config"]},
{"run":0,"category":4,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,940],"secret":["no",10,"panel"],"personal":["yes",790,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/email"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/flow"]},
{"run":0,"category":11,"type":[19,710],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",60,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/port"]},
{"run":0,"secret":["yes",50,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/servers"]},
{"run":0,"secret":["yes",330,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/address"]},
{"run":0,"category":3,"type":[9,940],"secret":["no",20,"panel"],"personal":["yes",830,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/email"]},
{"run":0,"category":0,"type":[0,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/flow"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",980,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/port"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_inbound_fallback"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/alpn"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/dest"]},
{"run":0,"category":1,"type":[8,900],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/name"]},
{"run":0,"category":1,"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/path"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/type"]},
{"run":0,"category":1,"type":[20,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/xver"]},
{"run":0,"secret":["yes",930,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config"]},
{"run":0,"secret":["yes",980,"contents"],"personal":["yes",670,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/clients"]},
{"run":0,"secret":["yes",980,"contents"],"personal":["yes",580,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",10,"panel"],"personal":["yes",850,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array/object/email"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array/object/flow"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array/object/password"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/alpn"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/dest"]},
{"run":0,"category":1,"type":[8,970],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/name"]},
{"run":0,"category":1,"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/path"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/type"]},
{"run":0,"category":1,"type":[20,810],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/xver"]},
{"run":0,"secret":["yes",920,"contents"],"personal":["yes",540,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/users"]},
{"run":0,"secret":["yes",960,"contents"],"personal":["yes",630,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",10,"panel"],"personal":["yes",860,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array/object/email"]},
{"run":0,"category":0,"type":[0,700],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array/object/flow"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",70,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array/object/password"]},
{"run":0,"secret":["yes",50,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_target"]},
{"run":0,"category":4,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_target/field_type/object/address"]},
{"run":0,"category":3,"type":[9,960],"secret":["no",10,"panel"],"personal":["yes",810,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_target/field_type/object/email"]},
{"run":0,"category":0,"type":[0,810],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_target/field_type/object/flow"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_target/field_type/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_target/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_server_target/field_type/object/port"]},
{"run":0,"secret":["yes",940,"contents"],"personal":["yes",180,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_user_config"]},
{"run":0,"category":3,"type":[9,980],"secret":["no",10,"panel"],"personal":["yes",800,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_user_config/field_type/object/email"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_user_config/field_type/object/flow"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_user_config/field_type/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",60,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/trojan_user_config/field_type/object/password"]},
{"run":0,"secret":["yes",940,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config"]},
{"run":0,"secret":["yes",980,"contents"],"personal":["yes",700,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/clients"]},
{"run":0,"secret":["yes",980,"tiebreak"],"personal":["yes",690,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/clients/field_type/array"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/decryption"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/alpn"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/dest"]},
{"run":0,"category":1,"type":[8,970],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/name"]},
{"run":0,"category":1,"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/path"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/type"]},
{"run":0,"category":1,"type":[20,760],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/xver"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/flow"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/testseed"]},
{"run":0,"category":7,"type":[10,910],"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/testseed/field_type/array"]},
{"run":0,"secret":["yes",880,"contents"],"personal":["yes",630,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/users"]},
{"run":0,"secret":["yes",980,"tiebreak"],"personal":["yes",700,"panel"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_config/field_type/object/users/field_type/array"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_fallback"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/alpn"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/dest"]},
{"run":0,"category":1,"type":[8,950],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/name"]},
{"run":0,"category":1,"secret":["no",70,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/path"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/type"]},
{"run":0,"category":1,"type":[20,820],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/xver"]},
{"run":0,"secret":["yes",390,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,960],"secret":["no",10,"panel"],"personal":["yes",770,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/email"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/encryption"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/flow"]},
{"run":0,"category":1,"type":[1,830],"secret":["yes",960,"tiebreak"],"personal":["yes",260,"owner"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/id"]},
{"run":0,"category":11,"type":[19,850],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/level"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/port"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/reverse"]},
{"run":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/reverse/field_type/object/sniffing"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/reverse/field_type/object/tag"]},
{"run":0,"category":1,"secret":["no",160,"panel"],"personal":["no",40,"panel"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/seed"]},
{"run":0,"category":4,"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/testpre"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/testseed"]},
{"run":0,"category":7,"type":[10,860],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/testseed/field_type/array"]},
{"run":0,"secret":["yes",100,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext"]},
{"run":0,"secret":["yes",230,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array/object/port"]},
{"run":0,"secret":["yes",900,"contents"],"personal":["yes",580,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array/object/users"]},
{"run":0,"secret":["yes",940,"tiebreak"],"personal":["yes",650,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array/object/users/field_type/array"]},
{"run":0,"secret":["yes",170,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_vnext"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_vnext/field_type/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_vnext/field_type/object/port"]},
{"run":0,"secret":["yes",860,"contents"],"personal":["yes",600,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_vnext/field_type/object/users"]},
{"run":0,"secret":["yes",930,"tiebreak"],"personal":["yes",690,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_outbound_vnext/field_type/object/users/field_type/array"]},
{"run":0,"secret":["unresolved",210,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_reverse_config"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_reverse_config/field_type/object/sniffing"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vless_reverse_config/field_type/object/tag"]},
{"run":0,"secret":["yes",930,"contents"],"personal":["yes",290,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_account"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_account/field_type/object/experiments"]},
{"run":0,"category":1,"type":[1,910],"secret":["yes",980,"tiebreak"],"personal":["yes",180,"owner"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_account/field_type/object/id"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_account/field_type/object/security"]},
{"run":0,"secret":["unresolved",250,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_default_config"]},
{"run":0,"category":11,"type":[19,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_default_config/field_type/object/level"]},
{"run":0,"secret":["yes",870,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_inbound_config"]},
{"run":0,"secret":["yes",980,"contents"],"personal":["yes",630,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_inbound_config/field_type/object/clients"]},
{"run":0,"secret":["yes",970,"tiebreak"],"personal":["yes",670,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_inbound_config/field_type/object/clients/field_type/array"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_inbound_config/field_type/object/default"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_inbound_config/field_type/object/default/field_type/object/level"]},
{"run":0,"secret":["yes",950,"contents"],"personal":["yes",640,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_inbound_config/field_type/object/users"]},
{"run":0,"secret":["yes",960,"tiebreak"],"personal":["yes",700,"panel"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_inbound_config/field_type/object/users/field_type/array"]},
{"run":0,"secret":["yes",430,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,960],"secret":["no",10,"panel"],"personal":["yes",780,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/email"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/experiments"]},
{"run":0,"category":1,"type":[1,810],"secret":["yes",900,"tiebreak"],"personal":["yes",400,"owner"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/id"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/level"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/port"]},
{"run":0,"category":0,"type":[0,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/security"]},
{"run":0,"secret":["yes",280,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext"]},
{"run":0,"secret":["yes",330,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array/object/port"]},
{"run":0,"secret":["yes",930,"contents"],"personal":["yes",590,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array/object/users"]},
{"run":0,"secret":["yes",940,"tiebreak"],"personal":["yes",640,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array/object/users/field_type/array"]},
{"run":0,"secret":["yes",260,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_target"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_target/field_type/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_target/field_type/object/port"]},
{"run":0,"secret":["yes",930,"contents"],"personal":["yes",570,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_target/field_type/object/users"]},
{"run":0,"secret":["yes",910,"tiebreak"],"personal":["yes",670,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/inbound_protocols/field_type/object/vmess_outbound_target/field_type/object/users/field_type/array"]},
{"run":0,"secret":["yes",70,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/outbound_protocols"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/blackhole_config"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/blackhole_config/field_type/object/response"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/fragment"]},
{"run":0,"category":8,"type":[13,920],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/fragment/field_type/object/interval"]},
{"run":0,"category":9,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/fragment/field_type/object/length"]},
{"run":0,"category":7,"type":[16,800],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/fragment/field_type/object/maxSplit"]},
{"run":0,"category":7,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/fragment/field_type/object/packets"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/domainStrategy"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/finalRules"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/action"]},
{"run":0,"category":8,"type":[13,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/blockDelay"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/ip"]},
{"run":0,"category":4,"type":[6,760],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/ip/field_type/array"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/network"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/finalRules/field_type/array/object/port"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/fragment"]},
{"run":0,"category":8,"type":[13,940],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/fragment/field_type/object/interval"]},
{"run":0,"category":9,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/fragment/field_type/object/length"]},
{"run":0,"category":7,"type":[16,830],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/fragment/field_type/object/maxSplit"]},
{"run":0,"category":7,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/fragment/field_type/object/packets"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/ipsBlocked"]},
{"run":0,"category":4,"type":[6,910],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/ipsBlocked/field_type/array"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noise"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noise/field_type/object/applyTo"]},
{"run":0,"category":8,"type":[13,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noise/field_type/object/delay"]},
{"run":0,"category":10,"secret":["no",90,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noise/field_type/object/packet"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noise/field_type/object/type"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noises"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array/object/applyTo"]},
{"run":0,"category":8,"type":[13,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array/object/delay"]},
{"run":0,"category":10,"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array/object/packet"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/noises/field_type/array/object/type"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/proxyProtocol"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/redirect"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/targetStrategy"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_config/field_type/object/userLevel"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_final_rule_config"]},
{"run":0,"category":0,"type":[0,830],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/action"]},
{"run":0,"category":8,"type":[13,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/blockDelay"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/ip"]},
{"run":0,"category":4,"type":[6,800],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/ip/field_type/array"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/network"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/freedom_final_rule_config/field_type/object/port"]},
{"run":0,"secret":["yes",710,"contents"],"personal":["yes",120,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_account"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",980,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_account/field_type/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",140,"panel"],"personal":["yes",260,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_account/field_type/object/user"]},
{"run":0,"secret":["yes",310,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,980],"secret":["no",20,"panel"],"personal":["yes",430,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/email"]},
{"run":0,"secret":["unresolved",370,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/headers"]},
{"run":0,"category":10,"secret":["unresolved",370,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/headers/field_type/map"]},
{"run":0,"category":1,"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/headers/field_type/map/@key"]},
{"run":0,"category":11,"type":[19,850],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/level"]},
{"run":0,"category":2,"type":[2,990],"secret":["yes",970,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/pass"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/port"]},
{"run":0,"secret":["yes",670,"contents"],"personal":["no",110,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/servers"]},
{"run":0,"secret":["yes",130,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array/object/port"]},
{"run":0,"secret":["yes",700,"contents"],"personal":["no",310,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array/object/users"]},
{"run":0,"secret":["yes",740,"tiebreak"],"personal":["unresolved",400,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/servers/field_type/array/object/users/field_type/array"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",310,"panel"],"personal":["yes",140,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_client_config/field_type/object/user"]},
{"run":0,"secret":["yes",400,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_remote_config"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_remote_config/field_type/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_remote_config/field_type/object/port"]},
{"run":0,"secret":["yes",700,"contents"],"personal":["no",400,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_remote_config/field_type/object/users"]},
{"run":0,"secret":["yes",780,"tiebreak"],"personal":["unresolved",490,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_remote_config/field_type/object/users/field_type/array"]},
{"run":0,"secret":["yes",120,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config"]},
{"run":0,"secret":["yes",560,"contents"],"personal":["yes",230,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/accounts"]},
{"run":0,"secret":["yes",810,"contents"],"personal":["yes",680,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/accounts/field_type/array"]},
{"run":0,"category":2,"type":[2,990],"secret":["yes",960,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/accounts/field_type/array/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",130,"panel"],"personal":["yes",560,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/accounts/field_type/array/object/user"]},
{"run":0,"category":5,"type":[12,770],"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/allowTransparent"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/userLevel"]},
{"run":0,"secret":["yes",590,"contents"],"personal":["yes",640,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/users"]},
{"run":0,"secret":["yes",840,"contents"],"personal":["yes",650,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/users/field_type/array"]},
{"run":0,"category":2,"type":[2,990],"secret":["yes",940,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/users/field_type/array/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",70,"panel"],"personal":["yes",560,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/http_server_config/field_type/object/users/field_type/array/object/user"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/noise"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/noise/field_type/object/applyTo"]},
{"run":0,"category":8,"type":[13,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/noise/field_type/object/delay"]},
{"run":0,"category":10,"secret":["no",110,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/noise/field_type/object/packet"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/noise/field_type/object/type"]},
{"run":0,"secret":["yes",880,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,950],"secret":["no",10,"panel"],"personal":["yes",720,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/email"]},
{"run":0,"category":11,"type":[19,740],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/port"]},
{"run":0,"secret":["yes",160,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers"]},
{"run":0,"secret":["yes",820,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array"]},
{"run":0,"category":4,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/address"]},
{"run":0,"category":3,"type":[9,950],"secret":["no",10,"panel"],"personal":["yes",630,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",20,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_client_config/field_type/object/servers/field_type/array/object/port"]},
{"run":0,"secret":["yes",790,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config"]},
{"run":0,"secret":["yes",390,"contents"],"personal":["yes",330,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients"]},
{"run":0,"secret":["yes",890,"contents"],"personal":["yes",460,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array"]},
{"run":0,"category":4,"type":[6,880],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/address"]},
{"run":0,"category":3,"type":[9,980],"secret":["no",10,"panel"],"personal":["yes",840,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/level"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/clients/field_type/array/object/port"]},
{"run":0,"category":3,"type":[9,950],"secret":["no",10,"panel"],"personal":["yes",680,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/email"]},
{"run":0,"category":11,"type":[19,810],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/method"]},
{"run":0,"category":0,"type":[0,820],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/network"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",10,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/password"]},
{"run":0,"secret":["yes",540,"contents"],"personal":["yes",300,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users"]},
{"run":0,"secret":["yes",930,"contents"],"personal":["yes",330,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array"]},
{"run":0,"category":4,"type":[6,840],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/address"]},
{"run":0,"category":3,"type":[9,990],"secret":["no",10,"panel"],"personal":["yes",770,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/level"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_config/field_type/object/users/field_type/array/object/port"]},
{"run":0,"secret":["yes",190,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_target"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/address"]},
{"run":0,"category":3,"type":[9,980],"secret":["no",20,"panel"],"personal":["yes",570,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/email"]},
{"run":0,"category":11,"type":[19,740],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",20,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_server_target/field_type/object/port"]},
{"run":0,"secret":["yes",870,"contents"],"personal":["yes",70,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_user_config"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",10,"panel"],"personal":["yes",820,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/level"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/method"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",20,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/shadowsocks_user_config/field_type/object/port"]},
{"run":0,"secret":["yes",760,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_account"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",20,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_account/field_type/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",100,"panel"],"personal":["yes",220,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_account/field_type/object/user"]},
{"run":0,"secret":["yes",480,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,940],"secret":["no",20,"panel"],"personal":["yes",660,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/email"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",980,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/pass"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/port"]},
{"run":0,"secret":["yes",50,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/servers"]},
{"run":0,"secret":["yes",190,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array/object/port"]},
{"run":0,"secret":["yes",640,"contents"],"personal":["no",350,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array/object/users"]},
{"run":0,"secret":["yes",850,"tiebreak"],"personal":["unresolved",470,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/servers/field_type/array/object/users/field_type/array"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",110,"panel"],"personal":["yes",370,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_client_config/field_type/object/user"]},
{"run":0,"secret":["yes",460,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_remote_config"]},
{"run":0,"category":4,"type":[6,710],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_remote_config/field_type/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_remote_config/field_type/object/port"]},
{"run":0,"secret":["yes",720,"contents"],"personal":["no",350,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_remote_config/field_type/object/users"]},
{"run":0,"secret":["yes",850,"tiebreak"],"personal":["unresolved",380,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_remote_config/field_type/object/users/field_type/array"]},
{"run":0,"secret":["yes",400,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config"]},
{"run":0,"secret":["yes",640,"contents"],"personal":["yes",310,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/accounts"]},
{"run":0,"secret":["yes",820,"contents"],"personal":["yes",500,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/accounts/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/accounts/field_type/array/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",180,"panel"],"personal":["yes",380,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/accounts/field_type/array/object/user"]},
{"run":0,"category":0,"secret":["no",240,"panel"],"personal":["no",50,"panel"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/auth"]},
{"run":0,"category":4,"type":[6,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/ip"]},
{"run":0,"category":5,"type":[12,730],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/udp"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/userLevel"]},
{"run":0,"secret":["yes",520,"contents"],"personal":["yes",430,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/users"]},
{"run":0,"secret":["yes",880,"contents"],"personal":["yes",520,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/users/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/users/field_type/array/object/pass"]},
{"run":0,"category":1,"type":[18,1000],"secret":["no",60,"panel"],"personal":["yes",450,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/socks_server_config/field_type/object/users/field_type/array/object/user"]},
{"run":0,"secret":["yes",760,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,950],"secret":["no",10,"panel"],"personal":["yes",760,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/email"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/flow"]},
{"run":0,"category":11,"type":[19,780],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/port"]},
{"run":0,"secret":["yes",30,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/servers"]},
{"run":0,"secret":["yes",450,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/address"]},
{"run":0,"category":3,"type":[9,920],"secret":["no",10,"panel"],"personal":["yes",670,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/email"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/flow"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_client_config/field_type/object/servers/field_type/array/object/port"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_inbound_fallback"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/alpn"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/dest"]},
{"run":0,"category":1,"type":[8,730],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/name"]},
{"run":0,"category":1,"secret":["no",60,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/path"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/type"]},
{"run":0,"category":1,"type":[20,790],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_inbound_fallback/field_type/object/xver"]},
{"run":0,"secret":["yes",550,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config"]},
{"run":0,"secret":["yes",970,"contents"],"personal":["yes",580,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/clients"]},
{"run":0,"secret":["yes",970,"contents"],"personal":["yes",640,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array"]},
{"run":0,"category":3,"type":[9,970],"secret":["no",20,"panel"],"personal":["yes",830,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array/object/email"]},
{"run":0,"category":0,"type":[0,810],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array/object/flow"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",60,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/clients/field_type/array/object/password"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/alpn"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/dest"]},
{"run":0,"category":1,"type":[8,950],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/name"]},
{"run":0,"category":1,"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/path"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/type"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/fallbacks/field_type/array/object/xver"]},
{"run":0,"secret":["yes",760,"contents"],"personal":["yes",430,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/users"]},
{"run":0,"secret":["yes",960,"contents"],"personal":["yes",620,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array"]},
{"run":0,"category":3,"type":[9,990],"secret":["no",20,"panel"],"personal":["yes",790,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array/object/email"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array/object/flow"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",1000,"panel"],"personal":["no",90,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_config/field_type/object/users/field_type/array/object/password"]},
{"run":0,"secret":["yes",170,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_target"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_target/field_type/object/address"]},
{"run":0,"category":3,"type":[9,960],"secret":["no",20,"panel"],"personal":["yes",720,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_target/field_type/object/email"]},
{"run":0,"category":0,"type":[0,820],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_target/field_type/object/flow"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_target/field_type/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",950,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_target/field_type/object/password"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_server_target/field_type/object/port"]},
{"run":0,"secret":["yes",750,"contents"],"personal":["yes",150,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_user_config"]},
{"run":0,"category":3,"type":[9,980],"secret":["no",10,"panel"],"personal":["yes",750,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_user_config/field_type/object/email"]},
{"run":0,"category":0,"type":[0,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_user_config/field_type/object/flow"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_user_config/field_type/object/level"]},
{"run":0,"category":2,"type":[2,1000],"secret":["yes",990,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/trojan_user_config/field_type/object/password"]},
{"run":0,"secret":["yes",840,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config"]},
{"run":0,"secret":["yes",980,"contents"],"personal":["yes",560,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/clients"]},
{"run":0,"secret":["yes",960,"tiebreak"],"personal":["yes",720,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/clients/field_type/array"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/decryption"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/alpn"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/dest"]},
{"run":0,"category":1,"type":[8,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/name"]},
{"run":0,"category":1,"secret":["no",90,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/path"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/type"]},
{"run":0,"category":1,"type":[20,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/fallbacks/field_type/array/object/xver"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/flow"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/testseed"]},
{"run":0,"category":7,"type":[10,870],"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/testseed/field_type/array"]},
{"run":0,"secret":["yes",840,"contents"],"personal":["yes",530,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/users"]},
{"run":0,"secret":["yes",980,"tiebreak"],"personal":["yes",750,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_config/field_type/object/users/field_type/array"]},
{"run":0,"secret":["unresolved",210,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_fallback"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/alpn"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/dest"]},
{"run":0,"category":1,"type":[8,860],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/name"]},
{"run":0,"category":1,"secret":["no",90,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/path"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/type"]},
{"run":0,"category":1,"type":[20,750],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_inbound_fallback/field_type/object/xver"]},
{"run":0,"secret":["yes",600,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,930],"secret":["no",10,"panel"],"personal":["yes",770,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/email"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/encryption"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/flow"]},
{"run":0,"category":1,"type":[1,720],"secret":["yes",750,"tiebreak"],"personal":["yes",230,"owner"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/id"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/level"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/port"]},
{"run":0,"secret":["unresolved",110,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/reverse"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/reverse/field_type/object/sniffing"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/reverse/field_type/object/tag"]},
{"run":0,"category":1,"secret":["no",200,"panel"],"personal":["no",20,"panel"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/seed"]},
{"run":0,"category":7,"secret":["no",50,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/testpre"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/testseed"]},
{"run":0,"category":7,"type":[10,890],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/testseed/field_type/array"]},
{"run":0,"secret":["yes",330,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext"]},
{"run":0,"secret":["yes",130,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array/object/port"]},
{"run":0,"secret":["yes",840,"contents"],"personal":["yes",300,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array/object/users"]},
{"run":0,"secret":["yes",940,"tiebreak"],"personal":["yes",580,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_config/field_type/object/vnext/field_type/array/object/users/field_type/array"]},
{"run":0,"secret":["yes",390,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_vnext"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_vnext/field_type/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_vnext/field_type/object/port"]},
{"run":0,"secret":["yes",730,"contents"],"personal":["yes",390,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_vnext/field_type/object/users"]},
{"run":0,"secret":["yes",830,"tiebreak"],"personal":["yes",580,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_outbound_vnext/field_type/object/users/field_type/array"]},
{"run":0,"secret":["unresolved",390,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_reverse_config"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_reverse_config/field_type/object/sniffing"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vless_reverse_config/field_type/object/tag"]},
{"run":0,"secret":["yes",870,"contents"],"personal":["yes",170,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_account"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_account/field_type/object/experiments"]},
{"run":0,"category":1,"type":[1,920],"secret":["yes",880,"tiebreak"],"personal":["yes",280,"owner"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_account/field_type/object/id"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_account/field_type/object/security"]},
{"run":0,"secret":["no",180,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_default_config"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_default_config/field_type/object/level"]},
{"run":0,"secret":["yes",890,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_inbound_config"]},
{"run":0,"secret":["yes",970,"contents"],"personal":["yes",620,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_inbound_config/field_type/object/clients"]},
{"run":0,"secret":["yes",960,"tiebreak"],"personal":["yes",700,"tiebreak"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_inbound_config/field_type/object/clients/field_type/array"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_inbound_config/field_type/object/default"]},
{"run":0,"category":11,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_inbound_config/field_type/object/default/field_type/object/level"]},
{"run":0,"secret":["yes",880,"contents"],"personal":["yes",570,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_inbound_config/field_type/object/users"]},
{"run":0,"secret":["yes",970,"tiebreak"],"personal":["yes",680,"panel"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_inbound_config/field_type/object/users/field_type/array"]},
{"run":0,"secret":["yes",740,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/address"]},
{"run":0,"category":3,"type":[9,930],"secret":["no",10,"panel"],"personal":["yes",700,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/email"]},
{"run":0,"category":5,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/experiments"]},
{"run":0,"category":1,"secret":["yes",800,"tiebreak"],"personal":["yes",240,"owner"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/id"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/level"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/port"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/security"]},
{"run":0,"secret":["yes",380,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext"]},
{"run":0,"secret":["yes",170,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array/object/port"]},
{"run":0,"secret":["yes",880,"contents"],"personal":["no",280,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array/object/users"]},
{"run":0,"secret":["yes",910,"tiebreak"],"personal":["unresolved",490,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_config/field_type/object/vnext/field_type/array/object/users/field_type/array"]},
{"run":0,"secret":["yes",430,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_target"]},
{"run":0,"category":4,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_target/field_type/object/address"]},
{"run":0,"category":4,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_target/field_type/object/port"]},
{"run":0,"secret":["yes",900,"contents"],"personal":["no",390,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_target/field_type/object/users"]},
{"run":0,"secret":["yes",880,"tiebreak"],"personal":["unresolved",490,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/config/field_type/object/outbound_protocols/field_type/object/vmess_outbound_target/field_type/object/users/field_type/array"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/policy"]},
{"run":0,"secret":["unresolved",0,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/policy/field_type/object/levels"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/policy/field_type/object/levels/field_type/json_schema"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["state#/fields/config/field_type/object/policy/field_type/object/levels/field_type/json_schema/additionalProperties"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/policy/field_type/object/levels/field_type/json_schema/patternProperties/^\\d+$"]},
{"run":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/policy/field_type/object/system"]},
{"run":0,"category":4,"type":[7,720],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/socket_port"]},
{"run":0,"category":12,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/dependencies"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/dependencies/field_type/array"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/oscal_source"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/running"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/software"]},
{"run":0,"category":1,"type":[17,930],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/source_locator"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_system"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/tools"]},
{"run":0,"category":1,"type":[20,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/version"]}
]}"####,
    }
}
// End source-owned Jev field context.
