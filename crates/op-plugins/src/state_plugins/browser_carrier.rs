//! Sealed declaration for the identity container's opaque browser TLS carrier.
//!
//! The stream is projected by 3tchedFS.  This plugin does not listen, route
//! or authenticate a browser. Its only methods attach the one Linux provider a
//! carrier holds, and they run only on that carrier's own mounted descriptor.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, DuplexStreamDecl, PluginSchema};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.network.browser-carrier.schema@v1"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct BrowserCarrierState {
    /// The carrier is deliberately opaque; TLS terminates inside the identity.
    #[serde(default)]
    pub protocol: String,
}

pub const BEGIN_PROVIDER_ATTACHMENT: &str = "begin_provider_attachment";
pub const COMPLETE_PROVIDER_ATTACHMENT: &str = "complete_provider_attachment";
pub const ACKNOWLEDGE_PROVIDER_REVOCATION: &str = "acknowledge_provider_revocation";

/// The versioned Linux provider subprotocols, and the desktop mount's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub enum ProviderSubprotocol {
    #[serde(rename = "3tched.app.v1")]
    App,
    #[serde(rename = "3tched.executor.v1")]
    Executor,
    #[serde(rename = "3tched.mount.v1")]
    Mount,
}

/// Start `challenge → proof → attached` for the provider on this carrier.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BeginProviderAttachmentInput {
    pub subprotocol: ProviderSubprotocol,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BeginProviderAttachmentOutput {
    /// Canonical UUID naming this carrier's one pending challenge.
    pub attachment_id: String,
    /// The bridge's challenge record, unpadded base64url.
    pub challenge: String,
}

/// Answer the pending challenge with the provider's proof and the door's
/// own exporter for this carrier.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentInput {
    pub attachment_id: String,
    /// The provider's proof record, unpadded base64url.
    pub proof: String,
    /// The door's TLS exporter for this carrier, unpadded base64url.
    pub exporter: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentOutput {
    /// The bridge's attached record, unpadded base64url.
    pub attached: String,
    /// One signed `ack` of the merged revocation pair must follow.
    pub expect_ack: bool,
    /// Reconciliation only: close once the exchange is done.
    pub close: bool,
}

/// Relay the connector's one signed acknowledgement of the merged pair.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeProviderRevocationInput {
    pub attachment_id: String,
    /// The connector's `ack` record, unpadded base64url.
    pub ack: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeProviderRevocationOutput {
    pub acknowledged: bool,
}

pub struct BrowserCarrierPlugin;

pub(super) const OPEN_CAPABILITY: &str = "cap.network.browser-carrier.open@v1";
pub(super) const OPEN_DESCRIPTION: &str =
    "Open the admitted browser TLS carrier for this exact identity container.";

#[async_trait]
impl StatePlugin for BrowserCarrierPlugin {
    fn name(&self) -> &str {
        "browser_carrier"
    }

    fn version(&self) -> &str {
        "1.3.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(browser_carrier_schema().subsidiary(|_| false))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        anyhow::bail!("browser carrier state is immutable")
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("browser carrier has no state mutation surface")
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("browser carrier readiness is verified by its mounted descriptor")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("browser carrier has no checkpoint surface")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("browser carrier has no rollback surface")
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

pub(crate) fn browser_carrier_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(BrowserCarrierState))
        .expect("browser carrier schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "browser_carrier",
        "1.3.0",
        "Identity-bound opaque browser TLS byte carrier projected only through 3tchedFS",
        &root,
    );
    schema.tags.push("immutable".to_owned());
    let capability = OPEN_CAPABILITY;
    schema.capabilities.insert(
        capability.to_owned(),
        CapabilityDecl {
            id: capability.to_owned(),
            description: OPEN_DESCRIPTION.to_owned(),
        },
    );
    schema.methods.insert(
        BEGIN_PROVIDER_ATTACHMENT.to_owned(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            BeginProviderAttachmentInput,
            BeginProviderAttachmentOutput,
        >(
            BEGIN_PROVIDER_ATTACHMENT,
            op_state_store::SideEffect::Mutation,
            false,
            capability,
            "mut.network.browser-carrier.provider-begin@v1",
        ),
    );
    schema.methods.insert(
        COMPLETE_PROVIDER_ATTACHMENT.to_owned(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            CompleteProviderAttachmentInput,
            CompleteProviderAttachmentOutput,
        >(
            COMPLETE_PROVIDER_ATTACHMENT,
            op_state_store::SideEffect::Mutation,
            false,
            capability,
            "mut.network.browser-carrier.provider-complete@v1",
        ),
    );
    schema.methods.insert(
        ACKNOWLEDGE_PROVIDER_REVOCATION.to_owned(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AcknowledgeProviderRevocationInput,
            AcknowledgeProviderRevocationOutput,
        >(
            ACKNOWLEDGE_PROVIDER_REVOCATION,
            op_state_store::SideEffect::Mutation,
            false,
            capability,
            "mut.network.browser-carrier.provider-acknowledge@v1",
        ),
    );
    schema.duplex_streams.insert(
        "browser_tls".to_owned(),
        DuplexStreamDecl {
            name: "browser_tls".to_owned(),
            description: "Opaque TLS bytes between the shared browser entry and this identity's UI door."
                .to_owned(),
            media_type: "application/octet-stream".to_owned(),
            max_chunk_bytes: 1024 * 1024,
            buffer_bytes: 4 * 1024 * 1024,
            required_capability: capability.to_owned(),
            subid: "mut.network.browser-carrier.open@v1".to_owned(),
        },
    );
    // One attached provider's framed records, between the door and the
    // bridge. The bridge verifies and correlates every record; the door
    // only carries them.
    for (stream, role, chunk, subid) in [
        ("provider_app", "app connector", 128 * 1024, "mut.network.browser-carrier.provider-app@v1"),
        ("provider_executor", "protected executor", 32 * 1024, "mut.network.browser-carrier.provider-executor@v1"),
    ] {
        schema.duplex_streams.insert(
            stream.to_owned(),
            DuplexStreamDecl {
                name: stream.to_owned(),
                description: format!("Framed provider records for this identity's attached {role}."),
                media_type: "application/octet-stream".to_owned(),
                max_chunk_bytes: chunk,
                buffer_bytes: 4 * chunk,
                required_capability: capability.to_owned(),
                subid: subid.to_owned(),
            },
        );
    }
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new("browser_carrier", |_ctx| std::sync::Arc::new(BrowserCarrierPlugin))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "browser_carrier",
        contract_sha256: "db123f7017bec9e26427b8d2a6a3e97e778b6f7cbd8896ba29e7da3ae9d888d1",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","enumerations_sets_choice","security_secrets_cryptography"],"types":["record_ref","enum","uuid"],"restricted_reasons":["secret"],"labels":[
{"run":0,"secret":["unresolved",260,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/additionalProperties"]},
{"run":0,"secret":["no",120,"panel"],"personal":["no",90,"panel"],"restricted":"no","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/ack"]},
{"run":0,"category":0,"type":[0,700],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/attachment_id"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/$defs/ProviderSubprotocol"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/additionalProperties"]},
{"run":0,"category":1,"type":[1,960],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/properties/subprotocol"]},
{"run":0,"secret":["yes",740,"contents"],"personal":["no",160,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args"]},
{"run":0,"secret":["no",80,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,720],"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/attachment_id"]},
{"run":0,"category":2,"secret":["yes",420,"panel"],"personal":["no",20,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/exporter"]},
{"run":0,"secret":["no",150,"panel"],"personal":["no",150,"panel"],"restricted":"no","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/proof"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",130,"contents"],"restricted":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/additionalProperties"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/properties/acknowledged"]},
{"run":0,"secret":["unresolved",280,"contents"],"personal":["unresolved",120,"contents"],"restricted":"unresolved","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns"]},
{"run":0,"secret":["no",70,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/additionalProperties"]},
{"run":0,"category":0,"type":[2,990],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/attachment_id"]},
{"run":0,"secret":["no",100,"panel"],"personal":["no",30,"panel"],"restricted":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/challenge"]},
{"run":0,"secret":["unresolved",290,"contents"],"personal":["unresolved",200,"contents"],"restricted":"unresolved","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/additionalProperties"]},
{"run":0,"secret":["no",320,"panel"],"personal":["no",90,"panel"],"restricted":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/attached"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/close"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/expect_ack"]},
{"run":0,"category":1,"type":[1,840],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/protocol"]}
]}"####,
    }
}
// End source-owned Jev field context.
