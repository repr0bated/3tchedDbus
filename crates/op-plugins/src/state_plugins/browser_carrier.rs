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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab37ae2214d9aa25bf01392e79cf0db515bdbd284fb27a8ab6b74e0c322acd1a","unstructured":"yes"} */ /// The carrier is deliberately opaque; TLS terminates inside the identity.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_68","chunk_sha256":"dd18d6edaf809607b9a3716ef4b77f401cda90d7dc6072d981a4484abb8aa3a5","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":520,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"f6f608e06457b25e85e1d680a703a8b8d84883558bbab3dcb9779e572f4752e1","unstructured":"no"} */ /// Canonical UUID naming this carrier's one pending challenge.
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"684ee046a046ad15f2d1392554370a38213f68c2e3541ead69163de03f83fbde","unstructured":"yes"} */ /// The bridge's challenge record, unpadded base64url.
    pub challenge: String,
}

/// Answer the pending challenge with the provider's proof and the door's
/// own exporter for this carrier.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentInput {
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[20,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8708ca8ed6fb553eaf52d30560bbe302cf0cc03ec6c37723d230294a046229ab","unstructured":"yes"} */ /// The provider's proof record, unpadded base64url.
    pub proof: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[20,980],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7866c1061775c6fbfdf1c4e720903d213d30f94c7692041e3b14d6baa32b37e3","unstructured":"yes"} */ /// The door's TLS exporter for this carrier, unpadded base64url.
    pub exporter: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":740,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9941f10ea691206810b24a619c1278cd0a4b1c6c8b633e26c7b6462fbbb760af","unstructured":"yes"} */ /// The bridge's attached record, unpadded base64url.
    pub attached: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93934fc57a05512249efec64ef24a433ac01bbc586424074f2456a3a8c85d952","unstructured":"no"} */ /// One signed `ack` of the merged revocation pair must follow.
    pub expect_ack: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4e3f764f098f4b0e0b39cea1e4673c1436095b58f27676ee1ebcdbc49f1e7fba","unstructured":"no"} */ /// Reconciliation only: close once the exchange is done.
    pub close: bool,
}

/// Relay the connector's one signed acknowledgement of the merged pair.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeProviderRevocationInput {
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[20,990],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71a884e99c584ea5181b1fe17d96dd4d5bac5ff4398b032c52aa99a1e4b2a8d9","unstructured":"yes"} */ /// The connector's `ack` record, unpadded base64url.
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
"group#ab37ae2214d9aa25bf01392e79cf0db515bdbd284fb27a8ab6b74e0c322acd1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab37ae2214d9aa25bf01392e79cf0db515bdbd284fb27a8ab6b74e0c322acd1a","unstructured":"yes","targets":["state#/fields/protocol"]},
"group#f6f608e06457b25e85e1d680a703a8b8d84883558bbab3dcb9779e572f4752e1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_68","chunk_sha256":"dd18d6edaf809607b9a3716ef4b77f401cda90d7dc6072d981a4484abb8aa3a5","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":520,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"f6f608e06457b25e85e1d680a703a8b8d84883558bbab3dcb9779e572f4752e1","unstructured":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/attachment_id"]},
"group#684ee046a046ad15f2d1392554370a38213f68c2e3541ead69163de03f83fbde":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"684ee046a046ad15f2d1392554370a38213f68c2e3541ead69163de03f83fbde","unstructured":"yes","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/challenge"]},
"group#8708ca8ed6fb553eaf52d30560bbe302cf0cc03ec6c37723d230294a046229ab":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[20,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8708ca8ed6fb553eaf52d30560bbe302cf0cc03ec6c37723d230294a046229ab","unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/proof"]},
"group#7866c1061775c6fbfdf1c4e720903d213d30f94c7692041e3b14d6baa32b37e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[20,980],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7866c1061775c6fbfdf1c4e720903d213d30f94c7692041e3b14d6baa32b37e3","unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/exporter"]},
"group#9941f10ea691206810b24a619c1278cd0a4b1c6c8b633e26c7b6462fbbb760af":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":740,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9941f10ea691206810b24a619c1278cd0a4b1c6c8b633e26c7b6462fbbb760af","unstructured":"yes","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/attached"]},
"group#93934fc57a05512249efec64ef24a433ac01bbc586424074f2456a3a8c85d952":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93934fc57a05512249efec64ef24a433ac01bbc586424074f2456a3a8c85d952","unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/expect_ack"]},
"group#4e3f764f098f4b0e0b39cea1e4673c1436095b58f27676ee1ebcdbc49f1e7fba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4e3f764f098f4b0e0b39cea1e4673c1436095b58f27676ee1ebcdbc49f1e7fba","unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/close"]},
"group#71a884e99c584ea5181b1fe17d96dd4d5bac5ff4398b032c52aa99a1e4b2a8d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[20,990],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71a884e99c584ea5181b1fe17d96dd4d5bac5ff4398b032c52aa99a1e4b2a8d9","unstructured":"yes","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/ack"]},
"group#69f1bd41e22724a874fb9f6d75954f42ac51667928ab36fdb2b58c60d995a718":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[20,990],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69f1bd41e22724a874fb9f6d75954f42ac51667928ab36fdb2b58c60d995a718","unstructured":"unresolved","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args"]},
"group#204107ebef8c26e6faf988fb9319092469c0575ccce8cc1e1e83c64291c9d5f9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"204107ebef8c26e6faf988fb9319092469c0575ccce8cc1e1e83c64291c9d5f9","unstructured":"no","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/additionalProperties"]},
"group#2e5f49329710eb33ae20c5fc008d73861b3854b5f1d1075cbafdaf9dd759791c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e5f49329710eb33ae20c5fc008d73861b3854b5f1d1075cbafdaf9dd759791c","unstructured":"yes","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/attachment_id"]},
"group#e214f466c581e98058b8ba2d11a77dffc15baa6fd43915ce0dbcfd15d0c9e2b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e214f466c581e98058b8ba2d11a77dffc15baa6fd43915ce0dbcfd15d0c9e2b1","unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns"]},
"group#b30af74eb17980fec0a4185d7ea1cd213292c1460a207d32ade1b81a96bdb09b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b30af74eb17980fec0a4185d7ea1cd213292c1460a207d32ade1b81a96bdb09b","unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/additionalProperties"]},
"group#64d8a40060e52fdaf6edb7a3625d156487daf9131edd9762c0c5e789e73f02ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"64d8a40060e52fdaf6edb7a3625d156487daf9131edd9762c0c5e789e73f02ad","unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/properties/acknowledged"]},
"group#a9947b69f7668cfbad2b4367328534d646f20dc37946a9d3b788adc9feb08d0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[20,990],"pii":[80,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a9947b69f7668cfbad2b4367328534d646f20dc37946a9d3b788adc9feb08d0e","unstructured":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args"]},
"group#39bcf81645ba76d9976ebbddb32e5cf48c8a92d7e7154c93d3b15b7bf4210b12":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39bcf81645ba76d9976ebbddb32e5cf48c8a92d7e7154c93d3b15b7bf4210b12","unstructured":"yes","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/$defs/ProviderSubprotocol"]},
"group#51d63f41ae30026d56a3c355b14298a73df368e5e454bc81478fac8c27ccfbcf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51d63f41ae30026d56a3c355b14298a73df368e5e454bc81478fac8c27ccfbcf","unstructured":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/additionalProperties"]},
"group#33440c98cd5cddac87b44b7ff0e3dafae6258a4799bc3a12ad187bbee025da06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33440c98cd5cddac87b44b7ff0e3dafae6258a4799bc3a12ad187bbee025da06","unstructured":"unresolved","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/properties/subprotocol"]},
"group#581af37940cefd3eacc89bd0054786be3d8bb4fad5aa25b24e36a1826a3a6fa6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[30,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"581af37940cefd3eacc89bd0054786be3d8bb4fad5aa25b24e36a1826a3a6fa6","unstructured":"unresolved","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns"]},
"group#f83274603a4569ec9441c78f706b18451d9652d1ddb21491839fc70f995ec625":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f83274603a4569ec9441c78f706b18451d9652d1ddb21491839fc70f995ec625","unstructured":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/additionalProperties"]},
"group#793ce15a311401b5a08495047634d0327fe08132468268a48e0cd028fb66fb60":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[30,970],"pii":[230,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"793ce15a311401b5a08495047634d0327fe08132468268a48e0cd028fb66fb60","unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args"]},
"group#8b62d06735476ca1fe0cc494058acb486d8d08dff373dfef65631f05d8574e01":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b62d06735476ca1fe0cc494058acb486d8d08dff373dfef65631f05d8574e01","unstructured":"no","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/additionalProperties"]},
"group#a3a4862b2baab6eb4318d7b1bab98a269c7a78d7bc84755ae75391bf38ec2647":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3a4862b2baab6eb4318d7b1bab98a269c7a78d7bc84755ae75391bf38ec2647","unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/attachment_id"]},
"group#47da630c43918b3afbbfd265bf45980077035f0acae8e6d68460f8c2a38d98d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47da630c43918b3afbbfd265bf45980077035f0acae8e6d68460f8c2a38d98d8","unstructured":"yes","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns"]},
"group#5de8e6b8d5f5d2d92255b2a6cc71191a2bbb38b470dc36374af20995ceaff6c0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5de8e6b8d5f5d2d92255b2a6cc71191a2bbb38b470dc36374af20995ceaff6c0","unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/additionalProperties"]}
}"####,
    }
}
// End source-owned Jev field context.
