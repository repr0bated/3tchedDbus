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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1672c2c03244fa785fa6743b6f79123bfec033a67cec738e09b6cda0dc7f70ae","st":[70,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The carrier is deliberately opaque; TLS terminates inside the identity.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"236eec3e41a4deb569903a29caa951d333ea1b880b8346c6a56588c69ca1cced","st":[74,950,3],"unstructured":"no","semantic_type_hint":"uuid"} */ /// Canonical UUID naming this carrier's one pending challenge.
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"46366336e25d1e2134880e8067b669a413af35d05b9f10ee57d01a4c0a06866a","st":[6,700,3],"unstructured":"no","semantic_type_hint":"content_payload"} */ /// The bridge's challenge record, unpadded base64url.
    pub challenge: String,
}

/// Answer the pending challenge with the provider's proof and the door's
/// own exporter for this carrier.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentInput {
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[20,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42110d354e0efb69088d2a5b379c7da8ae778aedde2bfe0ee1816bd2ddea7ffa","st":[6,280,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The provider's proof record, unpadded base64url.
    pub proof: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[20,980],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55438d4c1c8ee9065937d9d620c180011d580cec3c97c1ec2afee65d1896113c","st":[10,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The door's TLS exporter for this carrier, unpadded base64url.
    pub exporter: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteProviderAttachmentOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":740,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"55c8168853ffb7c494eb160a0b2cb8e6deee46f05bbe8eb758c3e7990b8bfa1f","st":[6,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The bridge's attached record, unpadded base64url.
    pub attached: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62b9a2a6da2b47f6a8db383179dcdd564d0c90a95c15424be47b5f904d665ac5","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// One signed `ack` of the merged revocation pair must follow.
    pub expect_ack: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"98cda671316023f1ab2adfede1c7d51d43ace5b370ea3ced4d2028624c788be0","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Reconciliation only: close once the exchange is done.
    pub close: bool,
}

/// Relay the connector's one signed acknowledgement of the merged pair.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeProviderRevocationInput {
    pub attachment_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[20,990],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c579c3fcabd72248a6d9d4dc2a74302556f649b5b9fef0dfd477f691a6495f6","st":[65,340,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// The connector's `ack` record, unpadded base64url.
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
        annotations_json: r####"{
"group#1672c2c03244fa785fa6743b6f79123bfec033a67cec738e09b6cda0dc7f70ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1672c2c03244fa785fa6743b6f79123bfec033a67cec738e09b6cda0dc7f70ae","st":[70,630,3],"unstructured":"yes","targets":["state#/fields/protocol"]},
"group#236eec3e41a4deb569903a29caa951d333ea1b880b8346c6a56588c69ca1cced":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"236eec3e41a4deb569903a29caa951d333ea1b880b8346c6a56588c69ca1cced","st":[74,950,3],"unstructured":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/attachment_id"]},
"group#46366336e25d1e2134880e8067b669a413af35d05b9f10ee57d01a4c0a06866a":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"46366336e25d1e2134880e8067b669a413af35d05b9f10ee57d01a4c0a06866a","st":[6,700,3],"unstructured":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/properties/challenge"]},
"group#42110d354e0efb69088d2a5b379c7da8ae778aedde2bfe0ee1816bd2ddea7ffa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[20,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42110d354e0efb69088d2a5b379c7da8ae778aedde2bfe0ee1816bd2ddea7ffa","st":[6,280,3],"unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/proof"]},
"group#55438d4c1c8ee9065937d9d620c180011d580cec3c97c1ec2afee65d1896113c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"identity_access","ip":[20,980],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55438d4c1c8ee9065937d9d620c180011d580cec3c97c1ec2afee65d1896113c","st":[10,580,3],"unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/exporter"]},
"group#55c8168853ffb7c494eb160a0b2cb8e6deee46f05bbe8eb758c3e7990b8bfa1f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_393","chunk_sha256":"a99d39e9296c309f173fe259a85fde0ec3fe6a77788517aa49ff6d6048b07447","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":740,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"55c8168853ffb7c494eb160a0b2cb8e6deee46f05bbe8eb758c3e7990b8bfa1f","st":[6,450,3],"unstructured":"yes","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/attached"]},
"group#62b9a2a6da2b47f6a8db383179dcdd564d0c90a95c15424be47b5f904d665ac5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62b9a2a6da2b47f6a8db383179dcdd564d0c90a95c15424be47b5f904d665ac5","st":[1,1000,3],"unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/expect_ack"]},
"group#98cda671316023f1ab2adfede1c7d51d43ace5b370ea3ced4d2028624c788be0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"98cda671316023f1ab2adfede1c7d51d43ace5b370ea3ced4d2028624c788be0","st":[1,1000,3],"unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/properties/close"]},
"group#1c579c3fcabd72248a6d9d4dc2a74302556f649b5b9fef0dfd477f691a6495f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[20,990],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c579c3fcabd72248a6d9d4dc2a74302556f649b5b9fef0dfd477f691a6495f6","st":[65,340,3],"unstructured":"yes","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/ack"]},
"group#603eb9b61232ee7be065d0907c90750e2b88d75cc3c338595d8a16af59aab6d5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[20,990],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"603eb9b61232ee7be065d0907c90750e2b88d75cc3c338595d8a16af59aab6d5","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args"]},
"group#289d4c5c0e7c7a9b5e654df0dc4ef642e9bd6f9994f0230c5d1e85e9a2259da1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"289d4c5c0e7c7a9b5e654df0dc4ef642e9bd6f9994f0230c5d1e85e9a2259da1","st":[58,1000,2],"unstructured":"no","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/additionalProperties"]},
"group#1e75d413d2baf661eb4aefca116779d6290fa0ef453db37c11261e9ddc1efb67":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e75d413d2baf661eb4aefca116779d6290fa0ef453db37c11261e9ddc1efb67","st":[57,640,3],"unstructured":"yes","targets":["method_input:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/args/properties/attachment_id"]},
"group#281f8e861979a480d26c5a51d404a91a26d6da1d04894652166bbee0d61e2c22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"281f8e861979a480d26c5a51d404a91a26d6da1d04894652166bbee0d61e2c22","st":[65,1000,2],"unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns"]},
"group#73fc85ae164af452dfd09a2925f4d18c61bc6200b715ac829cae195f78df7cd6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73fc85ae164af452dfd09a2925f4d18c61bc6200b715ac829cae195f78df7cd6","st":[58,1000,2],"unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/additionalProperties"]},
"group#ea802031a73abb2e405b806f4eaa942f89a97442aa72f35e7a07f2ff54508e98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ea802031a73abb2e405b806f4eaa942f89a97442aa72f35e7a07f2ff54508e98","st":[1,1000,3],"unstructured":"no","targets":["method_result:acknowledge_provider_revocation#/methods/acknowledge_provider_revocation/returns/properties/acknowledged"]},
"group#f06394499bb0b7d16c6e9c6b8d3bd6d3274487caec78638813e8e74b5b9923a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f06394499bb0b7d16c6e9c6b8d3bd6d3274487caec78638813e8e74b5b9923a3","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args"]},
"group#f05ec76665b27eb1b131b91a6670ff8752731b413fa9d458f84ac0dd9e078653":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f05ec76665b27eb1b131b91a6670ff8752731b413fa9d458f84ac0dd9e078653","st":[19,800,3],"unstructured":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/$defs/ProviderSubprotocol"]},
"group#f2a859118ae337dfe5f461e1be0ce326034a175fc249c693f873ebabeb38162f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2a859118ae337dfe5f461e1be0ce326034a175fc249c693f873ebabeb38162f","st":[58,1000,2],"unstructured":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/additionalProperties"]},
"group#1cb9adc4600f8b18aa8e1a5a9754184422a5ea52f3801905c25c120cb5684b28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cb9adc4600f8b18aa8e1a5a9754184422a5ea52f3801905c25c120cb5684b28","st":[59,950,3],"unstructured":"no","targets":["method_input:begin_provider_attachment#/methods/begin_provider_attachment/args/properties/subprotocol"]},
"group#eacd30c9e47375a437f826cdfe473bff08df1e5132ad3e2fa37f834e8733216c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eacd30c9e47375a437f826cdfe473bff08df1e5132ad3e2fa37f834e8733216c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns"]},
"group#2374ad75ece8a665c9ae0ec307f8193ec28de04453373aa7665901e8f3445e6f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"2374ad75ece8a665c9ae0ec307f8193ec28de04453373aa7665901e8f3445e6f","st":[58,1000,2],"unstructured":"no","targets":["method_result:begin_provider_attachment#/methods/begin_provider_attachment/returns/additionalProperties"]},
"group#7b7354e510c34f5b3161664e05037a81f386154808349c4652d48998885165a9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[30,970],"pii":[230,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b7354e510c34f5b3161664e05037a81f386154808349c4652d48998885165a9","st":[65,1000,2],"unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args"]},
"group#f7400750c6ebf346f778e8f75036d86077a58694c307c4781f7619c1bd87ff6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7400750c6ebf346f778e8f75036d86077a58694c307c4781f7619c1bd87ff6d","st":[58,1000,2],"unstructured":"no","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/additionalProperties"]},
"group#9817ce73449a5712c5115c0d5277270a9c62e19d568139310e4e7adfb1fceadc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9817ce73449a5712c5115c0d5277270a9c62e19d568139310e4e7adfb1fceadc","st":[57,750,3],"unstructured":"yes","targets":["method_input:complete_provider_attachment#/methods/complete_provider_attachment/args/properties/attachment_id"]},
"group#d25bb411afd9ea7f8bb924f3f8b0bb8a3012a71545ced6f9d298c28925264936":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d25bb411afd9ea7f8bb924f3f8b0bb8a3012a71545ced6f9d298c28925264936","st":[65,1000,2],"unstructured":"yes","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns"]},
"group#0daf9d026a0dca9f1e48d599865d23e5b7a1225f744505b9c31adcf5aa09617d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0daf9d026a0dca9f1e48d599865d23e5b7a1225f744505b9c31adcf5aa09617d","st":[58,1000,2],"unstructured":"no","targets":["method_result:complete_provider_attachment#/methods/complete_provider_attachment/returns/additionalProperties"]}
}"####,
    }
}
// End source-owned Jev field context.
