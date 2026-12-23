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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"432f544d760cf203a06e1a81db32cb921706b53fc69397ca3664b6c1a706ed69","unstructured":"yes"} */ /// The carrier is deliberately opaque; TLS terminates inside the identity.
    #[serde(default)]
    pub protocol: String,
}

pub const BEGIN_PROVIDER_ATTACHMENT: &str = "begin_provider_attachment";
pub const COMPLETE_PROVIDER_ATTACHMENT: &str = "complete_provider_attachment";
pub const ACKNOWLEDGE_PROVIDER_REVOCATION: &str = "acknowledge_provider_revocation";

/// The two versioned Linux provider subprotocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub enum ProviderSubprotocol {
    #[serde(rename = "3tched.app.v1")]
    App,
    #[serde(rename = "3tched.executor.v1")]
    Executor,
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_68","chunk_sha256":"dd18d6edaf809607b9a3716ef4b77f401cda90d7dc6072d981a4484abb8aa3a5","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"485f4c5a45f427347cff435275a3f75ab7dd58530df172ed44cd6444979056f0","unstructured":"no"} */ /// Canonical UUID naming this carrier's one pending challenge.
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c3047ae957c37ba07316b4c701df50222ff18a1c2357516d5ba4c5526c2563b4","unstructured":"yes"} */ /// The bridge's challenge record, unpadded base64url.
    pub challenge: String,
}

/// Answer the pending challenge with the provider's proof and the door's
/// own exporter for this carrier.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentInput {
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"850ee069fb13fbe966f1247e05277267a8688c9804e58f4a3b63299ccc079905","unstructured":"yes"} */ /// The provider's proof record, unpadded base64url.
    pub proof: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f5ea21cbfb1a4de703f11febe294efa8371d247373d770a8e4fde025179a048","unstructured":"yes"} */ /// The door's TLS exporter for this carrier, unpadded base64url.
    pub exporter: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d107c48294e26a06d0cec5abff9705cb70b1ec5b956695a23e9b9094b0412218","unstructured":"yes"} */ /// The bridge's attached record, unpadded base64url.
    pub attached: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aafab3669fe3b70b39e66c6188c6dd80e3ccfc64ff1a2bea16dc2f27ceb39428","unstructured":"no"} */ /// One signed `ack` of the merged revocation pair must follow.
    pub expect_ack: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"50e887409cdbec90aa41c7d4b6bdb6694a80ae1b2d7dc0aa4f865fbb595f1366","unstructured":"no"} */ /// Reconciliation only: close once the exchange is done.
    pub close: bool,
}

/// Relay the connector's one signed acknowledgement of the merged pair.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeProviderRevocationInput {
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d40bd6b0c6a711569b973d70e22c01656a9a528b31a0c2b8f747e1313c54ac6e","unstructured":"yes"} */ /// The connector's `ack` record, unpadded base64url.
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
        contract_sha256: "d157034b5ebb14c2715465941160c539c31cd2c47885eade5cd0374df6970082",
        annotations_json: r####"{
"group#432f544d760cf203a06e1a81db32cb921706b53fc69397ca3664b6c1a706ed69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"432f544d760cf203a06e1a81db32cb921706b53fc69397ca3664b6c1a706ed69","unstructured":"yes","targets":["state#/fields/protocol"]},
"group#485f4c5a45f427347cff435275a3f75ab7dd58530df172ed44cd6444979056f0":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_68","chunk_sha256":"dd18d6edaf809607b9a3716ef4b77f401cda90d7dc6072d981a4484abb8aa3a5","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"485f4c5a45f427347cff435275a3f75ab7dd58530df172ed44cd6444979056f0","unstructured":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/attachment_id"]},
"group#c3047ae957c37ba07316b4c701df50222ff18a1c2357516d5ba4c5526c2563b4":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c3047ae957c37ba07316b4c701df50222ff18a1c2357516d5ba4c5526c2563b4","unstructured":"yes","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/challenge"]},
"group#850ee069fb13fbe966f1247e05277267a8688c9804e58f4a3b63299ccc079905":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"850ee069fb13fbe966f1247e05277267a8688c9804e58f4a3b63299ccc079905","unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/proof"]},
"group#2f5ea21cbfb1a4de703f11febe294efa8371d247373d770a8e4fde025179a048":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f5ea21cbfb1a4de703f11febe294efa8371d247373d770a8e4fde025179a048","unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/exporter"]},
"group#d107c48294e26a06d0cec5abff9705cb70b1ec5b956695a23e9b9094b0412218":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d107c48294e26a06d0cec5abff9705cb70b1ec5b956695a23e9b9094b0412218","unstructured":"yes","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/attached"]},
"group#aafab3669fe3b70b39e66c6188c6dd80e3ccfc64ff1a2bea16dc2f27ceb39428":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aafab3669fe3b70b39e66c6188c6dd80e3ccfc64ff1a2bea16dc2f27ceb39428","unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/expect_ack"]},
"group#50e887409cdbec90aa41c7d4b6bdb6694a80ae1b2d7dc0aa4f865fbb595f1366":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"50e887409cdbec90aa41c7d4b6bdb6694a80ae1b2d7dc0aa4f865fbb595f1366","unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/close"]},
"group#d40bd6b0c6a711569b973d70e22c01656a9a528b31a0c2b8f747e1313c54ac6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d40bd6b0c6a711569b973d70e22c01656a9a528b31a0c2b8f747e1313c54ac6e","unstructured":"yes","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/ack"]},
"group#8e0da0a3d1661b851dd06ff1492ecc60213e490cec7c42cf6a92ac2cc2b76afa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e0da0a3d1661b851dd06ff1492ecc60213e490cec7c42cf6a92ac2cc2b76afa","unstructured":"unresolved","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args"]},
"group#0e746c5c6f71a39d62b69fae9d5731c92d557337ca955730e88212d68a68e0fa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e746c5c6f71a39d62b69fae9d5731c92d557337ca955730e88212d68a68e0fa","unstructured":"no","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/additionalProperties"]},
"group#e8954561f73577db103b43dd15ec917633b7119b2926bff04c143fde8f69637f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8954561f73577db103b43dd15ec917633b7119b2926bff04c143fde8f69637f","unstructured":"yes","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/attachment_id"]},
"group#062f0f2d712d28cd7d4fa8eca50faed537699d92c30e585f4e31df0723fd3fe4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"062f0f2d712d28cd7d4fa8eca50faed537699d92c30e585f4e31df0723fd3fe4","unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns"]},
"group#a00257c6ce1bf3bf89a27768ec489c629a297bb96fd1be2acdb3d511b95a3c58":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a00257c6ce1bf3bf89a27768ec489c629a297bb96fd1be2acdb3d511b95a3c58","unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/additionalProperties"]},
"group#d82ac1b1820ec9cdfb78e1b8902a169cc4a0b53d6838f9aff58cfb88cb625ab5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d82ac1b1820ec9cdfb78e1b8902a169cc4a0b53d6838f9aff58cfb88cb625ab5","unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/properties/acknowledged"]},
"group#e35324faa6d934458115918ba0a67a9bec83f4bc308dbf9160a6c6a0f31d32b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e35324faa6d934458115918ba0a67a9bec83f4bc308dbf9160a6c6a0f31d32b5","unstructured":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args"]},
"group#fd20952a0f29d947cfb57b3d652f29f17e7d224175863dcd17001471e476b90f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd20952a0f29d947cfb57b3d652f29f17e7d224175863dcd17001471e476b90f","unstructured":"yes","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/$defs/ProviderSubprotocol"]},
"group#ad8f36dd86a4ec04478df8dd92016a082f18bc6817d9544492f285a216aab312":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad8f36dd86a4ec04478df8dd92016a082f18bc6817d9544492f285a216aab312","unstructured":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/additionalProperties"]},
"group#afa0c0e7e35e515ab6f3f274b68d16476190a8aee3c6ec7ffe3ca3d5f0f2aeff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"afa0c0e7e35e515ab6f3f274b68d16476190a8aee3c6ec7ffe3ca3d5f0f2aeff","unstructured":"unresolved","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/properties/subprotocol"]},
"group#0b12316b3d0fed0af785bfb831ad5530f0eb41f643d13308bff8f854d284fd52":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b12316b3d0fed0af785bfb831ad5530f0eb41f643d13308bff8f854d284fd52","unstructured":"unresolved","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns"]},
"group#231eb87c351aa3e1c877ca0f1eea582aee6f4adcef66e6d92d623bdfd480d3df":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"231eb87c351aa3e1c877ca0f1eea582aee6f4adcef66e6d92d623bdfd480d3df","unstructured":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/additionalProperties"]},
"group#b54a5424f0dab06613f86c5fd0f181995f52e2f45dc8e6d7e7245655c9b42c5a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b54a5424f0dab06613f86c5fd0f181995f52e2f45dc8e6d7e7245655c9b42c5a","unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args"]},
"group#4850faa24bbde8a792744ae19788b9393c66aa580d1129e302f9308c00b0efcf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4850faa24bbde8a792744ae19788b9393c66aa580d1129e302f9308c00b0efcf","unstructured":"no","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/additionalProperties"]},
"group#6c3f47d391c776e1cec5e8f789f79027d128942e2eccddc5874c59dc1e79b011":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c3f47d391c776e1cec5e8f789f79027d128942e2eccddc5874c59dc1e79b011","unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/attachment_id"]},
"group#9caa01d367ae04b23df5922e4a4d3945f7d9e02d6bfca16dae2769bf100360c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9caa01d367ae04b23df5922e4a4d3945f7d9e02d6bfca16dae2769bf100360c7","unstructured":"yes","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns"]},
"group#acf70cd18f3dd3ce1874efae5937ef45eeef11906986c3b60659d937ce7d5763":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acf70cd18f3dd3ce1874efae5937ef45eeef11906986c3b60659d937ce7d5763","unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/additionalProperties"]}
}"####,
    }
}
// End source-owned Jev field context.
