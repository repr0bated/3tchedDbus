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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba4d24615592ed78558514bba9ab7cecf8bda70b0d13d4927576d00a05ca7b9b","st":[70,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The carrier is deliberately opaque; TLS terminates inside the identity.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_68","chunk_sha256":"dd18d6edaf809607b9a3716ef4b77f401cda90d7dc6072d981a4484abb8aa3a5","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":520,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"ffe1aaff3b40390a8f49e3192dece06cc6dec0e042c244adbce031f96e9fccb8","st":[74,910,3],"unstructured":"no","semantic_type_hint":"uuid"} */ /// Canonical UUID naming this carrier's one pending challenge.
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1664127ec8fb4cafa67d137212e7fc09511fc1406d8bcd0e65a5582bf3c6b4a1","st":[6,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The bridge's challenge record, unpadded base64url.
    pub challenge: String,
}

/// Answer the pending challenge with the provider's proof and the door's
/// own exporter for this carrier.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentInput {
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[20,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3a1094b1ba3ff5507de0d6c734c20b1ebf0da23bb9bf3cb19fc218b4d5230a0","st":[6,280,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The provider's proof record, unpadded base64url.
    pub proof: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[20,980],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2169146d443e5165fb4bb85bc9f2946335affc3ceabc86a45a86c72e8a86a185","st":[10,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The door's TLS exporter for this carrier, unpadded base64url.
    pub exporter: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":740,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e69c52e6c7756678be6242f9528b4dd5e0b36d50383a1d78c515d860c9fae7c4","st":[6,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The bridge's attached record, unpadded base64url.
    pub attached: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bff95b192e56fa5c012bbfb45927e6f539a019c7d3fa8d9b7fcf9e57de92a893","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// One signed `ack` of the merged revocation pair must follow.
    pub expect_ack: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"553d8d3ed7edcc40b938bc2a7479497f1a1a67698b525fde74b3666d2545779e","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Reconciliation only: close once the exchange is done.
    pub close: bool,
}

/// Relay the connector's one signed acknowledgement of the merged pair.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeProviderRevocationInput {
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[20,990],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0c882abf3b45bc73d086a506eeb2aea01103ff883ae8e6e611ec57f57c10a08","st":[65,340,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The connector's `ack` record, unpadded base64url.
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
"group#ba4d24615592ed78558514bba9ab7cecf8bda70b0d13d4927576d00a05ca7b9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba4d24615592ed78558514bba9ab7cecf8bda70b0d13d4927576d00a05ca7b9b","st":[70,630,3],"unstructured":"yes","targets":["state#/fields/protocol"]},
"group#ffe1aaff3b40390a8f49e3192dece06cc6dec0e042c244adbce031f96e9fccb8":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_68","chunk_sha256":"dd18d6edaf809607b9a3716ef4b77f401cda90d7dc6072d981a4484abb8aa3a5","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":520,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"ffe1aaff3b40390a8f49e3192dece06cc6dec0e042c244adbce031f96e9fccb8","st":[74,910,3],"unstructured":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/attachment_id"]},
"group#1664127ec8fb4cafa67d137212e7fc09511fc1406d8bcd0e65a5582bf3c6b4a1":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1664127ec8fb4cafa67d137212e7fc09511fc1406d8bcd0e65a5582bf3c6b4a1","st":[6,460,3],"unstructured":"yes","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/challenge"]},
"group#e3a1094b1ba3ff5507de0d6c734c20b1ebf0da23bb9bf3cb19fc218b4d5230a0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[20,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3a1094b1ba3ff5507de0d6c734c20b1ebf0da23bb9bf3cb19fc218b4d5230a0","st":[6,280,3],"unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/proof"]},
"group#2169146d443e5165fb4bb85bc9f2946335affc3ceabc86a45a86c72e8a86a185":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[20,980],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2169146d443e5165fb4bb85bc9f2946335affc3ceabc86a45a86c72e8a86a185","st":[10,580,3],"unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/exporter"]},
"group#e69c52e6c7756678be6242f9528b4dd5e0b36d50383a1d78c515d860c9fae7c4":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":740,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e69c52e6c7756678be6242f9528b4dd5e0b36d50383a1d78c515d860c9fae7c4","st":[6,450,3],"unstructured":"yes","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/attached"]},
"group#bff95b192e56fa5c012bbfb45927e6f539a019c7d3fa8d9b7fcf9e57de92a893":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bff95b192e56fa5c012bbfb45927e6f539a019c7d3fa8d9b7fcf9e57de92a893","st":[1,1000,3],"unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/expect_ack"]},
"group#553d8d3ed7edcc40b938bc2a7479497f1a1a67698b525fde74b3666d2545779e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"553d8d3ed7edcc40b938bc2a7479497f1a1a67698b525fde74b3666d2545779e","st":[1,1000,3],"unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/close"]},
"group#e0c882abf3b45bc73d086a506eeb2aea01103ff883ae8e6e611ec57f57c10a08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[20,990],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0c882abf3b45bc73d086a506eeb2aea01103ff883ae8e6e611ec57f57c10a08","st":[65,340,3],"unstructured":"yes","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/ack"]},
"group#8d4a8e78357949f09c143317b0a97881f391ce0b16b576d6a164a0ed2d6b1680":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[20,990],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d4a8e78357949f09c143317b0a97881f391ce0b16b576d6a164a0ed2d6b1680","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args"]},
"group#5bc22067c3bc35a2557ea3371866b1ce52d13424f6377da6be5adbd905c31f95":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5bc22067c3bc35a2557ea3371866b1ce52d13424f6377da6be5adbd905c31f95","st":[58,1000,2],"unstructured":"no","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/additionalProperties"]},
"group#70112a582c013a0e32c591cd697dba40b6cd0cb97faf4bd643f05b53340f4c6e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70112a582c013a0e32c591cd697dba40b6cd0cb97faf4bd643f05b53340f4c6e","st":[57,640,3],"unstructured":"yes","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/attachment_id"]},
"group#189f8985aeea758c6296e1c94ac4e526bdad33c35936aa334a381eb7a4e3ad3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"189f8985aeea758c6296e1c94ac4e526bdad33c35936aa334a381eb7a4e3ad3c","st":[65,1000,2],"unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns"]},
"group#8acb59edd0361ca1701393ae06148a2bfa307ad0fc938b751a7a659b3da76e35":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8acb59edd0361ca1701393ae06148a2bfa307ad0fc938b751a7a659b3da76e35","st":[58,1000,2],"unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/additionalProperties"]},
"group#40d7569473a4710d69aa5520a84a1f2b85434a2fb3b566f7d00aeddb3b98c128":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"40d7569473a4710d69aa5520a84a1f2b85434a2fb3b566f7d00aeddb3b98c128","st":[1,1000,3],"unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/properties/acknowledged"]},
"group#ee07e7e9e2aee071e214fbd169607510e781c395b7a8f831cd46ce0b63da4ade":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[20,990],"pii":[80,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ee07e7e9e2aee071e214fbd169607510e781c395b7a8f831cd46ce0b63da4ade","st":[65,1000,2],"unstructured":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args"]},
"group#0deb12a5ca4e6293724b60d2b02d6dd0579d0df905d45d422b9d157682bdf98b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0deb12a5ca4e6293724b60d2b02d6dd0579d0df905d45d422b9d157682bdf98b","st":[19,700,3],"unstructured":"yes","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/$defs/ProviderSubprotocol"]},
"group#ef61868371c41c414e6bc6c4f145c52e68fa4f930a262f6d4695e812f4465288":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef61868371c41c414e6bc6c4f145c52e68fa4f930a262f6d4695e812f4465288","st":[58,1000,2],"unstructured":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/additionalProperties"]},
"group#c250da0204003a164ea06a7d2fd6cfd45f56941361a1d3ea92eb51c7f16d34c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c250da0204003a164ea06a7d2fd6cfd45f56941361a1d3ea92eb51c7f16d34c4","st":[59,540,3],"unstructured":"unresolved","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/properties/subprotocol"]},
"group#edd24c1893d2fa6bc14da1b5bc07db1f1d2c66803922ea747a1e7548c105a9ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[30,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"edd24c1893d2fa6bc14da1b5bc07db1f1d2c66803922ea747a1e7548c105a9ad","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns"]},
"group#a33ba557abda0b9748d1695463d17f0021793faf8afe5eb86ac09b792021358e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a33ba557abda0b9748d1695463d17f0021793faf8afe5eb86ac09b792021358e","st":[58,1000,2],"unstructured":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/additionalProperties"]},
"group#51b6173b574f6814a95eec86f5dc04502f5c5feaa963f6cce35609f95a0723e0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[30,970],"pii":[230,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51b6173b574f6814a95eec86f5dc04502f5c5feaa963f6cce35609f95a0723e0","st":[65,1000,2],"unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args"]},
"group#f796223e329080efe02567e425f8840b603aff5fef6365869950ea3caa8df34c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f796223e329080efe02567e425f8840b603aff5fef6365869950ea3caa8df34c","st":[58,1000,2],"unstructured":"no","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/additionalProperties"]},
"group#61ce9f0be3ec043b33e7c9648c56b5707e2e3a37948253b252bbb33870af0fb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61ce9f0be3ec043b33e7c9648c56b5707e2e3a37948253b252bbb33870af0fb4","st":[57,750,3],"unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/attachment_id"]},
"group#e9e06a715ff55ce620b41e9f1137365ac6a3571847799b3c016286beead95511":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9e06a715ff55ce620b41e9f1137365ac6a3571847799b3c016286beead95511","st":[65,1000,2],"unstructured":"yes","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns"]},
"group#a83064fd852c21e8aa8d41498562ceed98dea377542384f7fdafa5244fb934bf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a83064fd852c21e8aa8d41498562ceed98dea377542384f7fdafa5244fb934bf","st":[58,1000,2],"unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/additionalProperties"]}
}"####,
    }
}
// End source-owned Jev field context.
