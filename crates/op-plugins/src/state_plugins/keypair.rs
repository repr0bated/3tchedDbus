//! GB.Keypair plugin — schemars-seeded, D-Bus-backed keypair declaration state.
//!
//! This is the reference implementation of the GB (Golden Bridge) plugin
//! pattern: the plugin file owns the schemars seed (state struct), the
//! `PluginSchema` contract is derived from that seed, and method declarations
//! use typed input/output structs via `method_decl_from_schemars_with_output`.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::json;
use simd_json::prelude::*;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
mod agent;
pub use agent::dispatch_keypair_method;

// =============================================================================
// PLUGIN ENTRY: identity and typed schema seed
// =============================================================================

const PLUGIN_NAME: &str = "keypair";
const PLUGIN_VERSION: &str = "2.0.0";
const PLUGIN_CATEGORY: &str = "service";
const PLUGIN_DESCRIPTION: &str = "Public identities advertised by the configured SSH agent";
const PLUGIN_DISPLAY_NAME: &str = "GB.Keypair";

/// Keypair declaration state.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.keypair.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct KeypairState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_fc2b04f55c4eddea0bcaa29e_structured-v3_1","chunk_sha256":"ace59803133eb4388433039977312b6144758a974038f3c0d3e6f8dd9b81784e","source_sha256":"2ff9f8dff719798cf27604d1f6168c19c61413f1217ecb1c20255d9b9a01e282","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-12.md","version_id":"ver_fc2b04f55c4eddea0bcaa29e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5745ce86d2b190b45c8ce6d820b7d18706b93e16397ceb5a26e953d39c257f51","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Managed keypairs.
    #[serde(default)]
    #[schemars(
        description = "Managed keypairs",
        extend("x-oscal-subid" = "exp.service.keypair.keypairs.render@v1")
    )]
    pub keypairs: Vec<Keypair>,
}

/// A single SSH keypair (state-side declaration).
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Keypair {
    /// Keypair name.
    #[schemars(
        description = "Keypair name",
        example = &"id_ed25519",
        extend("x-oscal-subid" = "exp.service.keypair.name.declare@v1")
    )]
    pub name: String,

    /// Public-key algorithm.
    #[schemars(
        description = "Public-key algorithm",
        example = &"ssh-ed25519",
        extend("x-oscal-subid" = "exp.service.keypair.algorithm.declare@v1")
    )]
    pub algorithm: String,

    /// Public key material.
    #[serde(default)]
    #[schemars(
        description = "Public key material",
        extend("x-oscal-subid" = "exp.service.keypair.public-key.declare@v1")
    )]
    pub public_key: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"42c5be02f540ad5bb23ef3e34d9ba855c8de2544173a4bc9f60f9035b05f71e2","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the keypair is present on the system.
    #[serde(default)]
    #[schemars(
        description = "Whether the keypair is present on the system",
        extend("x-oscal-subid" = "obs.service.keypair.present.detect@v1")
    )]
    pub present: bool,
}

/// Typed input for the `list_keypairs` method (empty — no parameters).
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.keypair.list.input@v1"))]
#[serde(deny_unknown_fields)]
pub struct ListKeypairsInput {}

/// Typed output for the `list_keypairs` method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.keypair.list.output@v1"))]
pub struct ListKeypairsOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47bf7f3ddfc413b5b9d0791611e5f72c6069a6dfc892a625a2b86edf21f5f4ab","st":[66,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Provider scope; this is an agent inventory, not a scan of key files.
    pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,1000],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"12d3327d2649f748c1b0c8abc7fc576967c160adfac17a7c61bc53b3cea2dab5","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Discovered keypairs.
    #[schemars(
        description = "Discovered keypairs",
        extend("x-oscal-subid" = "exp.service.keypair.list.keypairs.render@v1")
    )]
    pub keypairs: Vec<KeypairInfo>,
}

/// A single keypair as returned by `list_keypairs` (output-side view).
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.keypair.keypair-info.list@v1"))]
pub struct KeypairInfo {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_1058","chunk_sha256":"647c88bc7fa6308e49f9767aaff9e03db9407f1ff7c6361e975f0d440dd8e93f","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5e4c9a8ddb4633dfde43a3171f67feacde9afd42609b45336722c0267527effb","st":[26,1000,3],"unstructured":"unresolved","semantic_type_hint":"hash_digest"} */ /// SHA-256 fingerprint of the SSH public-key wire encoding.
    pub fingerprint: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,990],"pii":[390,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"73fe08416d2f34b9a25292e8e190dd3f80ca2cf7f98f1662994649a97266f070","st":[57,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Keypair name.
    #[schemars(
        description = "Keypair name",
        example = &"id_ed25519",
        extend("x-oscal-subid" = "exp.service.keypair.info.name.render@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"secret":[920,2310]},"ip":[0,1000],"pii":[70,940]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"configuration","source_fingerprint":"be4d0e62521c5ff88bec75c3641e1740635a25b926825933217bc8b32d0500e7","st":[66,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Public-key algorithm.
    #[schemars(
        description = "Public-key algorithm",
        example = &"ssh-ed25519",
        extend("x-oscal-subid" = "exp.service.keypair.info.algorithm.render@v1")
    )]
    pub algorithm: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8025","chunk_sha256":"6cb5b5569227dc8892d56030f135c7bd511337459bf25e05ddc05baa14cdc4c7","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[790,610]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ead65adc9faf62359cdd130ebf578ee3758f3e5c468c432e91958d7d03df0336","st":[54,960,1],"unstructured":"yes","semantic_type_hint":"public_key"} */ /// Public key material.
    #[serde(default)]
    #[schemars(
        description = "Public key material",
        extend("x-oscal-subid" = "exp.service.keypair.info.public-key.render@v1")
    )]
    pub public_key: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"secret":[980,2280]},"ip":[0,1000],"pii":[170,820]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"68310a49c720ff27f2395d243465e7c83d73ca3f9d33fcf3dcc94c9ec43f937b","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the agent advertised this identity. This does not assert that
    /// signing is currently permitted or that private material is exportable.
    #[serde(default)]
    #[schemars(
        description = "Identity advertised by the SSH agent; signing availability is not tested",
        extend("x-oscal-subid" = "obs.service.keypair.info.present.render@v1")
    )]
    pub present: bool,
}

// =============================================================================
// PLUGIN BODY: D-Bus-backed behavior only
// =============================================================================

pub struct KeypairPlugin;

impl Default for KeypairPlugin {
    fn default() -> Self {
        Self
    }
}

impl KeypairPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for KeypairPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(
            keypair_schema()
                .subsidiary(|capability| matches!(capability, "cap.service.keypair.list@v1")),
        )
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "unknown".to_string(),
                desired_hash: "unknown".to_string(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: Value::null(),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: true,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

// =============================================================================
// PLUGIN EXIT: publish the single PluginSchema contract
// =============================================================================

/// Derived `keypair` schema from the `KeypairState` struct.
pub fn keypair_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(KeypairState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.to_string();
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.to_string());
    schema.methods.insert(
        "list_keypairs".to_string(),
        method_decl_from_schemars_with_output::<ListKeypairsInput, ListKeypairsOutput>(
            "list_keypairs",
            SideEffect::Read,
            true,
            "cap.service.keypair.list@v1",
            "obs.service.keypair.list@v1",
        ),
    );
    schema.capabilities.insert(
        "cap.service.keypair.list@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.keypair.list@v1".to_string(),
            description: "Grants: list_keypairs.".to_string(),
        },
    );

    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_is_schemars_seeded_and_typed() {
        let schema = keypair_schema();
        assert_eq!(schema.name, PLUGIN_NAME);
        assert_eq!(schema.version, PLUGIN_VERSION);
        assert_eq!(schema.display_name, Some(PLUGIN_DISPLAY_NAME.to_string()));
        assert!(schema.fields.contains_key("keypairs"));
        assert!(schema.methods.contains_key("list_keypairs"));
    }

    /// Every `x-oscal-subid` annotation in the derived schema must be a valid
    /// OSCAL subid according to the canonical taxonomy.
    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(KeypairState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        assert!(!subids.is_empty(), "expected at least one subid");
        for subid in subids {
            crate::state_plugins::common::oscal::validate_subid(&subid)
                .unwrap_or_else(|e| panic!("invalid subid {subid}: {e}"));
        }
    }

    fn collect_subids(value: &serde_json::Value, out: &mut Vec<String>) {
        if let serde_json::Value::Object(map) = value {
            if let Some(subid) = map.get("x-oscal-subid").and_then(|v| v.as_str()) {
                out.push(subid.to_string());
            }
            for v in map.values() {
                collect_subids(v, out);
            }
        } else if let serde_json::Value::Array(arr) = value {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(KeypairPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "keypair",
        contract_sha256: "e1c797feba780e6bc90037818578e05b1681ab253d54feebc2b44b8325a7f850",
        annotations_json: r####"{
"group#5745ce86d2b190b45c8ce6d820b7d18706b93e16397ceb5a26e953d39c257f51":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_fc2b04f55c4eddea0bcaa29e_structured-v3_1","chunk_sha256":"ace59803133eb4388433039977312b6144758a974038f3c0d3e6f8dd9b81784e","source_sha256":"2ff9f8dff719798cf27604d1f6168c19c61413f1217ecb1c20255d9b9a01e282","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-12.md","version_id":"ver_fc2b04f55c4eddea0bcaa29e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5745ce86d2b190b45c8ce6d820b7d18706b93e16397ceb5a26e953d39c257f51","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/keypairs"]},
"group#42c5be02f540ad5bb23ef3e34d9ba855c8de2544173a4bc9f60f9035b05f71e2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"42c5be02f540ad5bb23ef3e34d9ba855c8de2544173a4bc9f60f9035b05f71e2","st":[1,990,3],"unstructured":"no","targets":["state#/fields/keypairs/field_type/array/object/present"]},
"group#47bf7f3ddfc413b5b9d0791611e5f72c6069a6dfc892a625a2b86edf21f5f4ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47bf7f3ddfc413b5b9d0791611e5f72c6069a6dfc892a625a2b86edf21f5f4ab","st":[66,350,3],"unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/properties/source"]},
"group#12d3327d2649f748c1b0c8abc7fc576967c160adfac17a7c61bc53b3cea2dab5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,1000],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"12d3327d2649f748c1b0c8abc7fc576967c160adfac17a7c61bc53b3cea2dab5","st":[3,970,3],"unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/properties/keypairs"]},
"group#5e4c9a8ddb4633dfde43a3171f67feacde9afd42609b45336722c0267527effb":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_1058","chunk_sha256":"647c88bc7fa6308e49f9767aaff9e03db9407f1ff7c6361e975f0d440dd8e93f","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5e4c9a8ddb4633dfde43a3171f67feacde9afd42609b45336722c0267527effb","st":[26,1000,3],"unstructured":"unresolved","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/fingerprint"]},
"group#73fe08416d2f34b9a25292e8e190dd3f80ca2cf7f98f1662994649a97266f070":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,990],"pii":[390,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"73fe08416d2f34b9a25292e8e190dd3f80ca2cf7f98f1662994649a97266f070","st":[57,590,3],"unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/name"]},
"group#be4d0e62521c5ff88bec75c3641e1740635a25b926825933217bc8b32d0500e7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"secret":[920,2310]},"ip":[0,1000],"pii":[70,940]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"configuration","source_fingerprint":"be4d0e62521c5ff88bec75c3641e1740635a25b926825933217bc8b32d0500e7","st":[66,520,3],"unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/algorithm"]},
"group#ead65adc9faf62359cdd130ebf578ee3758f3e5c468c432e91958d7d03df0336":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8025","chunk_sha256":"6cb5b5569227dc8892d56030f135c7bd511337459bf25e05ddc05baa14cdc4c7","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access","pii":[790,610]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ead65adc9faf62359cdd130ebf578ee3758f3e5c468c432e91958d7d03df0336","st":[54,960,1],"unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/public_key"]},
"group#68310a49c720ff27f2395d243465e7c83d73ca3f9d33fcf3dcc94c9ec43f937b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"secret":[980,2280]},"ip":[0,1000],"pii":[170,820]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"68310a49c720ff27f2395d243465e7c83d73ca3f9d33fcf3dcc94c9ec43f937b","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/present"]},
"group#94e9da02fe5efd6049c2d7d0739d4c998d6d73f372bb2eb6838b579a9157de50":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[10,1000],"pii":[270,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"94e9da02fe5efd6049c2d7d0739d4c998d6d73f372bb2eb6838b579a9157de50","st":[65,540,3],"unstructured":"yes","targets":["state#/fields/keypairs/field_type/array"]},
"group#10bbb2cf04d328f3186f9b078f67162f250fba57b928063ab7793cccd7715d5b":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","decisions":{"direct_pii":[990,2250],"linkable_pii":[990,2250],"secret":[910,2500]},"ip":[0,1000],"pii":[70,940]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"configuration","source_fingerprint":"10bbb2cf04d328f3186f9b078f67162f250fba57b928063ab7793cccd7715d5b","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/keypairs/field_type/array/object/algorithm"]},
"group#382359fc3be6362aad7f21ac919b239f2d5d9fe72b664342ac319db5504096fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[20,980],"pii":[400,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"382359fc3be6362aad7f21ac919b239f2d5d9fe72b664342ac319db5504096fa","st":[57,630,3],"unstructured":"yes","targets":["state#/fields/keypairs/field_type/array/object/name"]},
"group#7d89d2b770bc4e521f9d8af2b684607afbf355726994bbe763b764bcc91b1977":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","decisions":{"direct_pii":[950,2360],"linkable_pii":[950,2360],"proprietary_ip":[800,2340],"secret":[980,2590]},"ip":[0,1000],"pii":[270,750]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"7d89d2b770bc4e521f9d8af2b684607afbf355726994bbe763b764bcc91b1977","st":[54,960,1],"unstructured":"yes","targets":["state#/fields/keypairs/field_type/array/object/public_key"]},
"group#bf89d2a79af5c7c45b0560976f5cd180d553fbb615d970b43d3e10bf699680c3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bf89d2a79af5c7c45b0560976f5cd180d553fbb615d970b43d3e10bf699680c3","st":[65,1000,2],"unstructured":"no","targets":["method_input:list_keypairs#/methods/list_keypairs/args"]},
"group#3f6bef00baefe8636421d42913552d352ae1e6a0a879174311973ac63b9a7789":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f6bef00baefe8636421d42913552d352ae1e6a0a879174311973ac63b9a7789","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_keypairs#/methods/list_keypairs/args/additionalProperties"]},
"group#ab19710e2fa3ea41c79afe1885d73107814831bc3bd0a2f7ea833ed8e4d62f53":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[10,990],"pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ab19710e2fa3ea41c79afe1885d73107814831bc3bd0a2f7ea833ed8e4d62f53","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_keypairs#/methods/list_keypairs/returns"]},
"group#b3bc8f37190be279761355de034bbb11301e62c14e7cee8b7a725d72be0616f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,990],"pii":[290,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b3bc8f37190be279761355de034bbb11301e62c14e7cee8b7a725d72be0616f4","st":[65,990,3],"unstructured":"unresolved","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo"]},
"group#38155d2eb5044734555850a11d581e337c62c83a45a3dc4449fb63cc20551774":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,1000],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38155d2eb5044734555850a11d581e337c62c83a45a3dc4449fb63cc20551774","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/properties/keypairs/items"]}
}"####,
    }
}
// End source-owned Jev field context.
