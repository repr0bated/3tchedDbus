//! Read-only TLS metadata for the identity's own browser door.
//! Connection attributes follow OpenTelemetry's TLS registry. The server
//! profile projects RFC 9645's hello parameters and IANA algorithm names.
//! https://opentelemetry.io/docs/specs/semconv/registry/attributes/tls/
//! https://www.rfc-editor.org/rfc/rfc9645.html#section-2.1.2.1
//! https://www.iana.org/assignments/tls-parameters/

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

pub const PLUGIN_NAME: &str = "tls";
pub const LOGIN: &str = "login";
pub const GET_CONNECTION: &str = "get_connection";
pub const GET_PROFILE: &str = "get_profile";
const VERSION: &str = "1.0.0";

// A reader already has permission to use this identity's browser carrier.
// The connection method additionally requires that very stream to be open.
const CAPABILITY: &str = super::browser_carrier::OPEN_CAPABILITY;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsRead {}

/// The sealed stream on my own mount. Neither a route selector nor a credential.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsHandoff {
    pub plugin: String,
    pub stream: String,
    pub schema_hash: String,
}

/// A connection-local subset of the OpenTelemetry TLS attribute registry.
/// Identifiers are unsigned IANA code points. Absent selections are omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-opdbus-source" = "https://opentelemetry.io/docs/specs/semconv/registry/attributes/tls/"))]
pub struct TlsConnection {
    #[serde(rename = "tls.established")]
    pub established: bool,
    #[serde(rename = "tls.protocol.name")]
    pub protocol: String,
    #[serde(rename = "tls.protocol.version")]
    pub version: String,
    #[serde(rename = "tls.cipher")]
    pub cipher: String,
    #[serde(rename = "tls.resumed")]
    pub resumed: bool,
    #[serde(rename = "tls.next_protocol", skip_serializing_if = "Option::is_none")]
    pub next_protocol: Option<String>,
    #[serde(rename = "tls.curve", skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    pub version_id: u16,
    pub cipher_suite_id: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub named_group_id: Option<u16>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsVersions {
    pub min: String,
    pub max: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CipherSuites {
    /// RFC 9645 hello parameters preserve the server's configured ordering.
    #[serde(rename = "cipher-suite")]
    pub names: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisteredAlgorithm {
    pub id: u16,
    pub name: String,
}

/// Hello parameters from ietf-tls-common with the door's ALPN list and
/// public IANA code points. This is a read-only projection of the profile.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
#[schemars(extend("x-opdbus-source" = "https://www.rfc-editor.org/rfc/rfc9645.html"))]
pub struct TlsProfile {
    pub tls_versions: TlsVersions,
    pub cipher_suites: CipherSuites,
    pub cipher_suite_ids: Vec<u16>,
    pub supported_groups: Vec<RegisteredAlgorithm>,
    pub alpn_protocols: Vec<String>,
    pub client_authentication: bool,
}

/// The profile is shared by the door implementation. Connection attributes
/// exist only on the private read receipt for the requesting live stream.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-category" = "network", "x-oscal-subid" = "sch.network.plugin.tls.schema@v1"))]
pub struct TlsState {
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.network.tls.profile@v1"))]
    pub profile: Option<TlsProfile>,
    #[schemars(extend("readOnly" = true, "x-opdbus-private" = true, "x-oscal-subid" = "obs.network.tls.connection@v1"))]
    pub connection: Option<TlsConnection>,
}

pub struct TlsPlugin;

#[async_trait]
impl StatePlugin for TlsPlugin {
    fn name(&self) -> &str { PLUGIN_NAME }
    fn version(&self) -> &str { VERSION }

    fn schema(&self) -> Option<PluginSchema> {
        let root = schemars::schema_for!(TlsState);
        let mut schema = super::schemars_adapter::plugin_schema_from_json(
            PLUGIN_NAME, VERSION, "My browser door's negotiated TLS attributes and supported profile",
            root.as_value(),
        );
        for method in [
            method_decl_from_schemars_with_output::<TlsRead, TlsHandoff>(
                LOGIN, SideEffect::Read, true, CAPABILITY, "obs.network.tls.login@v1",
            ),
            method_decl_from_schemars_with_output::<TlsRead, TlsConnection>(
                GET_CONNECTION, SideEffect::Read, true, CAPABILITY, "obs.network.tls.get-connection@v1",
            ),
            method_decl_from_schemars_with_output::<TlsRead, TlsProfile>(
                GET_PROFILE, SideEffect::Read, true, CAPABILITY, "obs.network.tls.get-profile@v1",
            ),
        ] {
            schema.methods.insert(method.name.clone(), method);
        }
        schema.capabilities.insert(CAPABILITY.into(), CapabilityDecl {
            id: CAPABILITY.into(),
            description: super::browser_carrier::OPEN_DESCRIPTION.into(),
        });
        Some(schema.subsidiary(|_| false))
    }

    async fn calculate_diff(&self, _: &Value, _: &Value) -> Result<StateDiff> {
        bail!("TLS observations are read-only")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        bail!("TLS configuration belongs to the door")
    }
    async fn verify_state(&self, _: &Value) -> Result<bool> {
        bail!("read negotiated values on the live TLS connection")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("TLS sessions cannot be checkpointed")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        bail!("TLS sessions cannot be restored")
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(TlsPlugin))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "tls",
        contract_sha256: "15ca7fd4cea9635efd537178383a6427de7df2b05fbeac1d4c3837715429c5cd",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["enumerations_sets_choice","identifiers_references","devops_cloud_sre"],"types":["record_ref","name","version","tag_list","tls_policy","plugin_ref","digest"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",160,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:get_connection#/methods/get_connection/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_connection#/methods/get_connection/args/additionalProperties"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",420,"contents"],"restricted":"unresolved","targets":["method_input:get_profile#/methods/get_profile/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:get_profile#/methods/get_profile/args/additionalProperties"]},
{"run":0,"secret":["unresolved",370,"contents"],"personal":["unresolved",320,"contents"],"restricted":"unresolved","targets":["method_input:login#/methods/login/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:login#/methods/login/args/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/cipher_suite_id"]},
{"run":0,"category":1,"type":[0,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/named_group_id"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/tls.cipher"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/tls.curve"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/tls.established"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/tls.next_protocol"]},
{"run":0,"category":1,"type":[1,700],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/tls.protocol.name"]},
{"run":0,"category":1,"type":[2,860],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/tls.protocol.version"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/tls.resumed"]},
{"run":0,"category":1,"type":[2,750],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_connection#/methods/get_connection/returns/properties/version_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/CipherSuites"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/CipherSuites/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/CipherSuites/properties/cipher-suite","state#/fields/profile/field_type/object/cipher-suites/field_type/object/cipher-suite"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/CipherSuites/properties/cipher-suite/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/RegisteredAlgorithm"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/RegisteredAlgorithm/additionalProperties"]},
{"run":0,"category":1,"type":[0,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/RegisteredAlgorithm/properties/id"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/RegisteredAlgorithm/properties/name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/TlsVersions"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/TlsVersions/additionalProperties"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/TlsVersions/properties/max"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/$defs/TlsVersions/properties/min"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",150,"schema"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/additionalProperties"]},
{"run":0,"category":0,"type":[3,790],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/properties/alpn-protocols"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/properties/alpn-protocols/items"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/properties/cipher-suite-ids"]},
{"run":0,"category":2,"type":[4,740],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/properties/cipher-suite-ids/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/properties/cipher-suites"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/properties/client-authentication"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/properties/supported-groups"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/properties/supported-groups/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_profile#/methods/get_profile/returns/properties/tls-versions"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:login#/methods/login/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:login#/methods/login/returns/additionalProperties"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:login#/methods/login/returns/properties/plugin"]},
{"run":0,"category":1,"type":[6,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:login#/methods/login/returns/properties/schema_hash"]},
{"run":0,"category":1,"secret":["no",130,"panel"],"personal":["no",20,"panel"],"restricted":"no","targets":["method_result:login#/methods/login/returns/properties/stream"]},
{"run":0,"secret":["unresolved",290,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/connection"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/connection/field_type/object/cipher_suite_id"]},
{"run":0,"category":1,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/connection/field_type/object/named_group_id"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/connection/field_type/object/tls.cipher"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/connection/field_type/object/tls.curve"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/connection/field_type/object/tls.established"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/connection/field_type/object/tls.next_protocol"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/connection/field_type/object/tls.protocol.name"]},
{"run":0,"category":1,"type":[2,900],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/connection/field_type/object/tls.protocol.version"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/connection/field_type/object/tls.resumed"]},
{"run":0,"category":1,"type":[2,770],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/connection/field_type/object/version_id"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["state#/fields/profile"]},
{"run":0,"category":0,"type":[3,750],"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/profile/field_type/object/alpn-protocols"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/profile/field_type/object/alpn-protocols/field_type/array"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/profile/field_type/object/cipher-suite-ids"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/profile/field_type/object/cipher-suite-ids/field_type/array"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/profile/field_type/object/cipher-suites"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/profile/field_type/object/cipher-suites/field_type/object/cipher-suite/field_type/array"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/profile/field_type/object/client-authentication"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/profile/field_type/object/supported-groups"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/profile/field_type/object/supported-groups/field_type/array"]},
{"run":0,"category":1,"type":[0,820],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/profile/field_type/object/supported-groups/field_type/array/object/id"]},
{"run":0,"category":1,"type":[1,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/profile/field_type/object/supported-groups/field_type/array/object/name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/profile/field_type/object/tls-versions"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/profile/field_type/object/tls-versions/field_type/object/max"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/profile/field_type/object/tls-versions/field_type/object/min"]}
]}"####,
    }
}
// End source-owned Jev field context.
