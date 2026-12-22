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
