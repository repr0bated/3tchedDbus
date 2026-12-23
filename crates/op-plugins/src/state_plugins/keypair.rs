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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_fc2b04f55c4eddea0bcaa29e_structured-v3_1","chunk_sha256":"ace59803133eb4388433039977312b6144758a974038f3c0d3e6f8dd9b81784e","source_sha256":"2ff9f8dff719798cf27604d1f6168c19c61413f1217ecb1c20255d9b9a01e282","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-12.md","version_id":"ver_fc2b04f55c4eddea0bcaa29e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5006a2931110a22f705515ef98adb994ee1b125b51f9aa841eab5bcc2cd3fee","unstructured":"yes"} */ /// Managed keypairs.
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

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1899b61c02ca95bd562dc934fbdc0afedd6928b18375f2684831224cefbf4e33","unstructured":"no"} */ /// Whether the keypair is present on the system.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db59c618e2bb6949b7e825b85db897bf280e0ec39b67be3de172c145179e6ddd","unstructured":"yes"} */ /// Provider scope; this is an agent inventory, not a scan of key files.
    pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"951c82e8ae27fa6dd2e0eefdc7f59e3a053f6e076db5b3e864ae2af394596980","unstructured":"yes"} */ /// Discovered keypairs.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_1058","chunk_sha256":"647c88bc7fa6308e49f9767aaff9e03db9407f1ff7c6361e975f0d440dd8e93f","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"45d1e968efdce430b24b7923a81da4e436cfd79b65e27df316b1f28fc32f1f7b","unstructured":"unresolved"} */ /// SHA-256 fingerprint of the SSH public-key wire encoding.
    pub fingerprint: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"14527c9aab6aa957518e1a4f51b87cd45a9a8b213d0f44dbbaba7bf9d3fb5dff","unstructured":"yes"} */ /// Keypair name.
    #[schemars(
        description = "Keypair name",
        example = &"id_ed25519",
        extend("x-oscal-subid" = "exp.service.keypair.info.name.render@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4bad00d3047a8705bc2329acfe2c51f8c936aa4f679efaf5be618cfcd6ad9a64","unstructured":"yes"} */ /// Public-key algorithm.
    #[schemars(
        description = "Public-key algorithm",
        example = &"ssh-ed25519",
        extend("x-oscal-subid" = "exp.service.keypair.info.algorithm.render@v1")
    )]
    pub algorithm: String,

    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8025","chunk_sha256":"6cb5b5569227dc8892d56030f135c7bd511337459bf25e05ddc05baa14cdc4c7","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"37a03da686c88029add451b11a6404062fa1476012edbb1b87e2e98fc8eb958d","unstructured":"yes"} */ /// Public key material.
    #[serde(default)]
    #[schemars(
        description = "Public key material",
        extend("x-oscal-subid" = "exp.service.keypair.info.public-key.render@v1")
    )]
    pub public_key: Option<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8072549f6f419ffd54f3cb0c4ef4ccc1a94e413dbc01bc55f7deefecdd2d188b","unstructured":"no"} */ /// Whether the agent advertised this identity. This does not assert that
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
"group#b5006a2931110a22f705515ef98adb994ee1b125b51f9aa841eab5bcc2cd3fee":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_fc2b04f55c4eddea0bcaa29e_structured-v3_1","chunk_sha256":"ace59803133eb4388433039977312b6144758a974038f3c0d3e6f8dd9b81784e","source_sha256":"2ff9f8dff719798cf27604d1f6168c19c61413f1217ecb1c20255d9b9a01e282","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/sc/sc-12.md","version_id":"ver_fc2b04f55c4eddea0bcaa29e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5006a2931110a22f705515ef98adb994ee1b125b51f9aa841eab5bcc2cd3fee","unstructured":"yes","targets":["state#/fields/keypairs"]},
"group#1899b61c02ca95bd562dc934fbdc0afedd6928b18375f2684831224cefbf4e33":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1899b61c02ca95bd562dc934fbdc0afedd6928b18375f2684831224cefbf4e33","unstructured":"no","targets":["state#/fields/keypairs/field_type/array/object/present"]},
"group#db59c618e2bb6949b7e825b85db897bf280e0ec39b67be3de172c145179e6ddd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db59c618e2bb6949b7e825b85db897bf280e0ec39b67be3de172c145179e6ddd","unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/properties/source"]},
"group#951c82e8ae27fa6dd2e0eefdc7f59e3a053f6e076db5b3e864ae2af394596980":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"951c82e8ae27fa6dd2e0eefdc7f59e3a053f6e076db5b3e864ae2af394596980","unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/properties/keypairs"]},
"group#45d1e968efdce430b24b7923a81da4e436cfd79b65e27df316b1f28fc32f1f7b":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_1058","chunk_sha256":"647c88bc7fa6308e49f9767aaff9e03db9407f1ff7c6361e975f0d440dd8e93f","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"45d1e968efdce430b24b7923a81da4e436cfd79b65e27df316b1f28fc32f1f7b","unstructured":"unresolved","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/fingerprint"]},
"group#14527c9aab6aa957518e1a4f51b87cd45a9a8b213d0f44dbbaba7bf9d3fb5dff":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"14527c9aab6aa957518e1a4f51b87cd45a9a8b213d0f44dbbaba7bf9d3fb5dff","unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/name"]},
"group#4bad00d3047a8705bc2329acfe2c51f8c936aa4f679efaf5be618cfcd6ad9a64":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4bad00d3047a8705bc2329acfe2c51f8c936aa4f679efaf5be618cfcd6ad9a64","unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/algorithm"]},
"group#37a03da686c88029add451b11a6404062fa1476012edbb1b87e2e98fc8eb958d":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_8025","chunk_sha256":"6cb5b5569227dc8892d56030f135c7bd511337459bf25e05ddc05baa14cdc4c7","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"37a03da686c88029add451b11a6404062fa1476012edbb1b87e2e98fc8eb958d","unstructured":"yes","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/public_key"]},
"group#8072549f6f419ffd54f3cb0c4ef4ccc1a94e413dbc01bc55f7deefecdd2d188b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8072549f6f419ffd54f3cb0c4ef4ccc1a94e413dbc01bc55f7deefecdd2d188b","unstructured":"no","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo/properties/present"]},
"group#62da786aaa32bc9ba58b9d233fec366402830e418147d37d1c2aeb8f2057e177":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"62da786aaa32bc9ba58b9d233fec366402830e418147d37d1c2aeb8f2057e177","unstructured":"yes","targets":["state#/fields/keypairs/field_type/array"]},
"group#4c7967d2e0f52000d0c8e4f36205ef70ec2c193da35f37886d23fe1984a65618":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c7967d2e0f52000d0c8e4f36205ef70ec2c193da35f37886d23fe1984a65618","unstructured":"yes","targets":["state#/fields/keypairs/field_type/array/object/algorithm"]},
"group#37f5c21b2a4bd499e6e9115d5857ba26a5a06690a6f44ca0e161ec84fffbefa8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"37f5c21b2a4bd499e6e9115d5857ba26a5a06690a6f44ca0e161ec84fffbefa8","unstructured":"yes","targets":["state#/fields/keypairs/field_type/array/object/name"]},
"group#11ce1963befbc04b2ab681a7398daf53986b5806acf82bdf27fb833f5bfaff32":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11ce1963befbc04b2ab681a7398daf53986b5806acf82bdf27fb833f5bfaff32","unstructured":"yes","targets":["state#/fields/keypairs/field_type/array/object/public_key"]},
"group#4b4396a9a6cf3a246d68a43f1e478f597d4647a09ed462e75a1ef9528c7912ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4b4396a9a6cf3a246d68a43f1e478f597d4647a09ed462e75a1ef9528c7912ce","unstructured":"no","targets":["method_input:list_keypairs#/methods/list_keypairs/args"]},
"group#e32659c36299885ecb91bc8f5426f3606aa5faa764327130de41bacc4b373cc8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e32659c36299885ecb91bc8f5426f3606aa5faa764327130de41bacc4b373cc8","unstructured":"no","targets":["method_input:list_keypairs#/methods/list_keypairs/args/additionalProperties"]},
"group#e4a4ea8b5244478799df75e39f20c57547f624e4cdc94d5346a4254788410ac0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4a4ea8b5244478799df75e39f20c57547f624e4cdc94d5346a4254788410ac0","unstructured":"unresolved","targets":["method_result:list_keypairs#/methods/list_keypairs/returns"]},
"group#0b8f6b16cb428aac942d755dc54bfa76913be0b01caf16257e7cc6d93f31de06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b8f6b16cb428aac942d755dc54bfa76913be0b01caf16257e7cc6d93f31de06","unstructured":"unresolved","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/$defs/KeypairInfo"]},
"group#44e06d396276dc7a4e5fe918db698fc14809d08df62f90ce7a37847094d1f47f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44e06d396276dc7a4e5fe918db698fc14809d08df62f90ce7a37847094d1f47f","unstructured":"unresolved","targets":["method_result:list_keypairs#/methods/list_keypairs/returns/properties/keypairs/items"]}
}"####,
    }
}
// End source-owned Jev field context.
