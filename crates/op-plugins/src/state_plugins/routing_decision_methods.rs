//! Typed proposal, gate, and owner-scoped decision-record contracts.

use anyhow::{Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use super::schema_tag_registry_methods::{
    CanonicalMappingRef, MAX_ID_BYTES, MAX_PAGE_SIZE, MAX_TEXT_BYTES, OpenFlowBindingRef,
    PolicyRecord, PolicyRule, PolicySnapshot, ResolvedTagRef, SchemaTagAssociation, TagDisposition,
    validate_text,
};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateOperation {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"workflow_operation","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"245f59acf22f821765beff496428ec6245ed021d9a51938e14fa503b414f89a9","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"workflow_operation","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8e1666bef0fbb3935616e10715e0adf6b4b47327c49c76ead8f93f5490ccbdb4","unstructured":"yes"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[60,950],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"dd70547806e66ab2ce0b99d9a3336d5bda790dc4f381049abf09554575445547","unstructured":"yes"} */ pub schema_hash: String,
}

impl CandidateOperation {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.plugin_id, "candidate plugin_id", MAX_ID_BYTES)?;
        validate_text(&self.method_key, "candidate method_key", MAX_ID_BYTES)?;
        validate_text(&self.schema_hash, "candidate schema_hash", MAX_ID_BYTES)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClassificationProposal {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"compliance_audit","ip":[20,990],"pii":[70,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f50e7de08b69d26530c20fe7338fa74c20a07f36022569b7c87a041853fe4f6a","unstructured":"yes"} */ pub tag: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"compliance_audit","ip":[10,990],"pii":[80,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"5226a8d398ee572e954cea4e31e85fe584ceb54abe4ece1080c38783b76f0e41","unstructured":"no"} */ /// Caller-asserted provenance; not backend-verified origin evidence.
    pub asserted_origin: ClassificationOrigin,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"compliance_audit","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aefc3b16fa0b87d0fe9b6d08f99dd96be17afd1389352f3f58847a8318eb15c5","unstructured":"no"} */ pub taxonomy_revision: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"compliance_audit","ip":[10,990],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc3260f49c9ffab47e05493658b7002abf1cbdc09a75c2c86df29be3072d6668","unstructured":"yes"} */ pub classifier_version: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"compliance_audit","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"61997a2a41643f547cc1163508fbee5d4109299dc6c2d3f86744001f8ee6f951","unstructured":"no"} */ pub uncertainty: Option<f64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationOrigin {
    Declaration,
    UserSelection,
    KeywordMatch,
    ModelProposal,
}

impl ClassificationProposal {
    pub fn validate(&self) -> Result<()> {
        if let Some(tag) = &self.tag {
            validate_text(tag, "classification tag", MAX_ID_BYTES)?;
        }
        if let Some(version) = &self.classifier_version {
            validate_text(version, "classifier_version", MAX_ID_BYTES)?;
        }
        if let Some(value) = self.uncertainty {
            ensure!(
                value.is_finite() && (0.0..=1.0).contains(&value),
                "uncertainty must be finite and between zero and one"
            );
        }
        ensure!(
            self.tag.is_some(),
            "classification proposal must contain a tag label"
        );
        Ok(())
    }
}

/// Backend-authenticated identity. Never accepted in a public proposal DTO.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCaller {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,1000],"pii":[680,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"c9116a61eb2565bb2608c9b77821423758c4c4807e50ae1dafc84db76d509c8a","unstructured":"yes"} */ pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,1000],"pii":[560,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e1730787a22df23d92c2948c90766ceb8760d9f81157f0c4f040b4cce912cd4","unstructured":"yes"} */ pub session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,990],"pii":[550,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"feb41a04ce845c2df39be8dffe32df34d8f51460ce72885ff69f47a123fd5962","unstructured":"yes"} */ pub owner_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[30,970],"pii":[370,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e2dc341f8624a5ea4c1a7a8e16b3af3cd181cc78e87cb2565a12a688bdeca7b","unstructured":"yes"} */ pub container: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[30,970],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3342cfe9c3ec19d2e969e67ac29063b005532e37c331196ba1a93aaf5eacbfc2","unstructured":"yes"} */ pub project_scope: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9122e7260d3878163d3840b5edfe6dc4896a7d6337a019bae8ff1b1adcbc9ad8","unstructured":"yes"} */ pub capabilities: BTreeSet<String>,
}

impl VerifiedCaller {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.principal_id, "principal_id", MAX_ID_BYTES)?;
        validate_text(&self.session_id, "session_id", MAX_ID_BYTES)?;
        validate_text(&self.owner_id, "owner_id", MAX_ID_BYTES)?;
        if let Some(value) = &self.container {
            validate_text(value, "container", MAX_ID_BYTES)?;
        }
        if let Some(value) = &self.project_scope {
            validate_text(value, "project_scope", MAX_ID_BYTES)?;
        }
        ensure!(
            self.capabilities.len() <= 256,
            "too many verified capabilities"
        );
        for capability in &self.capabilities {
            validate_text(capability, "verified capability", MAX_ID_BYTES)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResolvedOperationRef {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba64c782c92aeae24e9bd4cec2ffdd38a001d0a4203354814d537136bbc87b25","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"08dc0aca675472195f4532d467cb34f278e3c39ad411c47366985a1c20836e06","unstructured":"yes"} */ pub method_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"structural_metadata","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f00272295f5928f0ffe8ce69fb0bb69a53251be6196ecc28c4b175e0a639ee4","unstructured":"yes"} */ pub transport_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"5d7dbd717b96f19c96dc7e30a7a2b6db4050e6f990474f41b5807599b0637b3e","unstructured":"yes"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_21","chunk_sha256":"21c4c28f63df28a19eea90d1eb65a1e78fc3ff3632cfe1e0d3c44cdbb584f416","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":680,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"72ee92cb649b32a8b8e84a97d96943d1c52ef62c510f4dcff74ef93d2373e56c","unstructured":"yes"} */ pub schema_version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"ac8c2e97fcd0eb689e868ccf3cb9fbd091c7abd4ff7019f2610cad9a64e0c6b0","unstructured":"yes"} */ pub catalog_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d0f53f70950b8a2c021c9f02c3914991943cc65f934d7f334473974b43fc91f","unstructured":"yes"} */ pub subid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20d5f4ace84ab17094437eabc34861c5416a83cce891dbfbad3a9164a8ade234","unstructured":"yes"} */ pub required_capability: Option<String>,
}

impl ResolvedOperationRef {
    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("plugin_id", &self.plugin_id),
            ("method_key", &self.method_key),
            ("transport_name", &self.transport_name),
            ("schema_hash", &self.schema_hash),
            ("schema_version", &self.schema_version),
            ("catalog_hash", &self.catalog_hash),
            ("subid", &self.subid),
        ] {
            validate_text(value, name, MAX_ID_BYTES)?;
        }
        if let Some(capability) = &self.required_capability {
            validate_text(capability, "required_capability", MAX_ID_BYTES)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RequestedEffect {
    Local,
    Egress,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GateOutcome {
    AuthorizedLocal,
    AuthorizedEgress,
    Denied,
    Unresolved,
    Hold,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GateDiagnostic {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"compliance_audit","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f22da1c067a52c2d9b04a8428e56291295b91ad997254a6abef83101d402f8c8","unstructured":"yes"} */ pub code: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"compliance_audit","ip":[20,980],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0065b00455f555640e5c9f98f12713486d52da22911f49866e360fc52d11232f","unstructured":"yes"} */ pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GateResult {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_2037","chunk_sha256":"a15ba5a1f561b94fe05e3adcc71852d82e3101010aada071c6eadbd6f2585a4b","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"511de3841710540fad61c09a1c4cdad6baf6ff705f2efff02d9ffb5270046162","unstructured":"no"} */ pub outcome: GateOutcome,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"compliance_audit","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa1b7804cf370d27485d7379e0f805da0cfdca468f5ba145f96387a79c7c6299","unstructured":"no"} */ pub rule_revision: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"compliance_audit","ip":[90,910],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65c2521452bbe2f3d63727b491e53d47a5c8d3a97940419a2bc3ec38152faf08","unstructured":"yes"} */ pub diagnostic: Option<GateDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GateInput {
    pub caller: VerifiedCaller,
    /// Stable policy namespace selected by the backend, not derived from the
    /// caller's principal/session scope.
    pub policy_owner_id: String,
    pub operation: ResolvedOperationRef,
    pub classification: Option<ClassificationProposal>,
    /// Taxonomy revision read by the backend for this evaluation.
    pub current_taxonomy_revision: Option<u64>,
    /// Tag identity fetched from the reviewed registry, never from the caller's
    /// classification proposal.
    pub resolved_tag: Option<ResolvedTagRef>,
    /// Registry-resolved tag links for this exact sealed operation.
    pub tag_associations: Vec<SchemaTagAssociation>,
    /// `None` means the marker/policy source could not be read. It is not
    /// interpreted as an unprotected operation.
    pub policy_snapshot: Option<PolicySnapshot>,
    pub policy_read_succeeded: bool,
    pub marker_lookup_succeeded: bool,
    pub requested_effect: RequestedEffect,
    pub residual_validation_passed: bool,
    pub destination_class: Option<String>,
    pub provider_route: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReference {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"182178f1c4635471bc0b4bec447e69da220a54397a9b6a52238c3c9d9bec9595","unstructured":"yes"} */ pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_51","chunk_sha256":"a7de6199eb05d6c61f1ee9d29c70fbf8d5112e644d89331e39fb2dee35927408","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":390,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9ce5a9cb01ddcd6e1a0a884ae98efe17a39b385e93f34aa0f80809aa51ce0083","unstructured":"yes"} */ pub event_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[10,990],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"870e609dfb9db9b6e021edabfc00268702fe429aacf110128405f4762f6358f4","unstructured":"yes"} */ pub event_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"workflow_operation","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"39baed57727a7dc34e35074eff1427651bc5ba847f7f30687e37adf77c1c80d4","unstructured":"yes"} */ pub terminal_event_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[20,980],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"0dd961189374cd0d6d006063384183baf03b443a3f876b9b728a519c483e63f1","unstructured":"yes"} */ pub terminal_event_hash: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"workflow_operation","ip":[40,960],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"457b845df67af8bbe2eea512c71805c9093a73c8fb3351b93191f733123ad384","unstructured":"yes"} */ pub observed_state_ref: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"workflow_operation","ip":[10,990],"pii":[110,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"af7ac676a4c680e4b5d22f89b023885da0a110926d639c65c1e47b4d50c12ffe","unstructured":"yes"} */ pub outcome: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DecisionRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"20011c991db7737c799ff942e65d01204375e8e455ebf0e8901195607617daa4","unstructured":"yes"} */ pub decision_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[1180,470]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"2b30dbfbafe7ef678ff23365f002ae8121292bd5cdbca2363d51e678d5612cd3","unstructured":"yes"} */ pub verified_identity: VerifiedCaller,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"ba4f0bf3445773d9a315b76195bee2dfda24202a9a45cfb02c72d692a90fd335","unstructured":"unresolved"} */ pub operation_ref: ResolvedOperationRef,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"compliance_audit","ip":[80,920],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed085a24bed70f4d8f7dc08909f74c4f2ea2f8533fd896d689276cc0f3c76d2f","unstructured":"yes"} */ pub classification_proposal: Option<ClassificationProposal>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"compliance_audit","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"6020443939c6a8b2225ecac6a9c3619b2d73437216e94dc597e443d0caed2981","unstructured":"no"} */ /// True only when a backend independently verified the proposal's origin.
    /// The first slice has no such verifier and always stores false.
    pub classification_origin_verified: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"compliance_audit","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"963374fc8988ed146116df022928680ca490f6173dc2cc624ebb7770328cea8c","unstructured":"yes"} */ pub resolved_tag: Option<ResolvedTagRef>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"compliance_audit","ip":[20,980],"pii":[660,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecbc57253fd7c7426be605a30cb6ff5218cf08f9e9d50f4fdf0f401e3528890d","unstructured":"yes"} */ pub policy_owner_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"compliance_audit","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f88beab6b7bd991d3f94d835dbb4b4c4c1522eefd5d85a20a896b72e034ea0a","unstructured":"no"} */ pub policy_revision: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_27","chunk_sha256":"769b89b14721853ec038c8d4a51ddd79c072aece3013b7d59ed47857f3a4c32a","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"relationship","source_fingerprint":"95fbe39bd6c1f88e03b5c432b4a10ccf49c5890f2808e549d918e5f8ef7f9d89","unstructured":"yes"} */ pub canonical_mappings: Vec<CanonicalMappingRef>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"compliance_audit","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2719b30b11933afc466fddd121c0a1e3a9f1bfdab0e0bf375ced676e99431988","unstructured":"yes"} */ pub gate_result: GateResult,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfc16ca11e5cd8557c021536deaf69fd6075267b7f55c98c7b31f09a331427a4","unstructured":"yes"} */ pub openflow_binding: Option<OpenFlowBindingRef>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c13af7e1dae9fa6d67bbffe03ca96c7112218afd53122550d36c27ce26c0648f","unstructured":"yes"} */ pub execution_ref: Option<ExecutionReference>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"compliance_audit","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28c6ca193263d595e050e26bb9872b1d7b1ef1f06043ed81f6738b4b511d5881","unstructured":"no"} */ pub shadow_mode: bool,
}

/// The exact private document committed by `routing_decision` publication.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DecisionState {
    #[schemars(extend("readOnly" = true, "x-opdbus-private" = true))]
    pub revision: u64,
    #[schemars(extend("readOnly" = true, "x-opdbus-private" = true))]
    pub records: Vec<DecisionRecord>,
}

impl DecisionState {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.records.len() <= 10_000,
            "decision state exceeds retained-record bound"
        );
        ensure!(
            self.records.is_empty() || self.revision > 0,
            "nonempty decision state requires a positive revision"
        );
        let mut ids = BTreeSet::new();
        for record in &self.records {
            record.validate()?;
            ensure!(
                ids.insert(record.decision_id.as_str()),
                "duplicate decision_id"
            );
        }
        Ok(())
    }

    pub fn validate_for_owner(&self, owner_id: &str) -> Result<()> {
        validate_text(owner_id, "owner_id", MAX_ID_BYTES)?;
        self.validate()?;
        ensure!(
            self.records
                .iter()
                .all(|record| record.verified_identity.owner_id == owner_id),
            "decision state contains a record for another owner"
        );
        Ok(())
    }
}

impl DecisionRecord {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.decision_id, "decision_id", MAX_ID_BYTES)?;
        self.verified_identity.validate()?;
        self.operation_ref.validate()?;
        if let Some(proposal) = &self.classification_proposal {
            proposal.validate()?;
        }
        ensure!(
            !self.classification_origin_verified,
            "classification origin has no backend verifier in this slice"
        );
        if let Some(tag) = &self.resolved_tag {
            tag.validate()?;
        }
        if let Some(owner_id) = &self.policy_owner_id {
            validate_text(owner_id, "policy_owner_id", MAX_ID_BYTES)?;
        }
        ensure!(
            self.canonical_mappings.len() <= 64,
            "too many canonical mappings"
        );
        for mapping in &self.canonical_mappings {
            mapping.validate()?;
        }
        if let Some(binding) = &self.openflow_binding {
            binding.validate()?;
        }
        if let Some(diagnostic) = &self.gate_result.diagnostic {
            validate_text(&diagnostic.code, "gate diagnostic code", MAX_ID_BYTES)?;
            validate_text(&diagnostic.detail, "gate diagnostic detail", MAX_TEXT_BYTES)?;
        }
        if let Some(reference) = &self.execution_ref {
            validate_text(&reference.operation_id, "operation_id", MAX_ID_BYTES)?;
            validate_text(&reference.event_id, "event_id", MAX_ID_BYTES)?;
            validate_text(&reference.event_hash, "event_hash", MAX_ID_BYTES)?;
            if let Some(id) = &reference.terminal_event_id {
                validate_text(id, "terminal_event_id", MAX_ID_BYTES)?;
            }
            if let Some(hash) = &reference.terminal_event_hash {
                validate_text(hash, "terminal_event_hash", MAX_ID_BYTES)?;
            }
            if let Some(state_ref) = &reference.observed_state_ref {
                validate_text(state_ref, "observed_state_ref", MAX_ID_BYTES)?;
            }
            if let Some(outcome) = &reference.outcome {
                validate_text(outcome, "execution outcome", MAX_ID_BYTES)?;
            }
        }
        Ok(())
    }
}

/// Public proposal has no principal, operation_ref, policy, outcome, receipt,
/// or network mutation fields. Those are resolved/authored by the backend.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordDecisionInput {
    pub candidate: CandidateOperation,
    pub classification_proposal: Option<ClassificationProposal>,
    #[serde(default = "default_shadow_mode")]
    pub shadow_mode: bool,
}
fn default_shadow_mode() -> bool {
    true
}

impl RecordDecisionInput {
    pub fn validate(&self) -> Result<()> {
        self.candidate.validate()?;
        if let Some(classification) = &self.classification_proposal {
            classification.validate()?;
        }
        ensure!(
            self.shadow_mode,
            "only shadow-mode decision recording is implemented"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordDecisionOutput {
    pub decision: DecisionRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListDecisionsInput {
    #[schemars(range(min = 1, max = 100))]
    pub limit: u16,
    pub cursor: Option<String>,
}

impl ListDecisionsInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_PAGE_SIZE).contains(&self.limit),
            "limit is out of bounds"
        );
        if let Some(cursor) = &self.cursor {
            validate_text(cursor, "cursor", MAX_ID_BYTES)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionIdInput {
    pub decision_id: String,
}

impl DecisionIdInput {
    pub fn validate(&self) -> Result<()> {
        validate_text(&self.decision_id, "decision_id", MAX_ID_BYTES)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListDecisionsOutput {
    pub decisions: Vec<DecisionRecord>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDecisionOutput {
    pub decision: Option<DecisionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecheckInput {
    pub previous: GateInput,
    pub current: GateInput,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecheckOutput {
    pub result: GateResult,
}

/// Pure deterministic policy evaluation. Missing marker/policy evidence is a
/// hold; unresolved canonical references can never become an allow.
pub fn evaluate_gate(input: &GateInput) -> GateResult {
    let known_revision = input
        .policy_snapshot
        .as_ref()
        .map(|snapshot| snapshot.rule_revision)
        .filter(|revision| *revision > 0);
    let unresolved = |code: &str, detail: &str| GateResult {
        outcome: GateOutcome::Unresolved,
        rule_revision: known_revision,
        diagnostic: Some(GateDiagnostic {
            code: code.into(),
            detail: detail.into(),
        }),
    };
    let hold = |code: &str, detail: &str| GateResult {
        outcome: GateOutcome::Hold,
        rule_revision: known_revision,
        diagnostic: Some(GateDiagnostic {
            code: code.into(),
            detail: detail.into(),
        }),
    };
    if input.caller.validate().is_err()
        || input.operation.validate().is_err()
        || validate_text(&input.policy_owner_id, "policy_owner_id", MAX_ID_BYTES).is_err()
    {
        return hold(
            "invalid_context",
            "verified caller, policy owner, or resolved operation is malformed",
        );
    }
    if let Some(proposal) = &input.classification {
        if proposal.validate().is_err() {
            return unresolved(
                "invalid_classification",
                "classification proposal failed validation",
            );
        }
        let Some(current) = input
            .current_taxonomy_revision
            .filter(|revision| *revision > 0)
        else {
            return unresolved(
                "taxonomy_unavailable",
                "current taxonomy revision is unavailable",
            );
        };
        if proposal.taxonomy_revision != Some(current) {
            return unresolved(
                "taxonomy_revision_stale",
                "classification proposal does not pin the current taxonomy revision",
            );
        }
    }
    if !input.policy_read_succeeded {
        return hold(
            "policy_unavailable",
            "policy or protected-method marker could not be read",
        );
    }
    if !input.marker_lookup_succeeded {
        return hold(
            "marker_lookup_unavailable",
            "protected-method marker lookup did not complete",
        );
    }
    let Some(snapshot) = &input.policy_snapshot else {
        return hold("policy_unavailable", "policy snapshot is absent");
    };
    if snapshot.owner_id != input.policy_owner_id {
        return hold(
            "owner_mismatch",
            "policy snapshot is outside the configured policy-owner scope",
        );
    }
    if let Some(marker) = &snapshot.marker {
        if marker.validate().is_err()
            || marker.plugin_id != input.operation.plugin_id
            || marker.method_key != input.operation.method_key
            || marker.schema_hash != input.operation.schema_hash
        {
            return hold(
                "marker_mismatch",
                "protected-method marker does not match the resolved operation",
            );
        }
    }
    if let Some(required) = &input.operation.required_capability {
        if !input.caller.capabilities.contains(required) {
            return GateResult {
                outcome: GateOutcome::Denied,
                rule_revision: Some(snapshot.rule_revision),
                diagnostic: Some(GateDiagnostic {
                    code: "capability_denied".into(),
                    detail: "verified caller lacks the operation capability".into(),
                }),
            };
        }
    }
    if snapshot.rule_revision == 0 {
        return unresolved("policy_revision_unknown", "policy revision is missing");
    }
    if snapshot.records.len() > 256 {
        return hold(
            "policy_snapshot_oversized",
            "policy snapshot exceeds its bound",
        );
    }
    let mut seen_policy_ids = BTreeSet::new();
    for record in &snapshot.records {
        if record.validate().is_err() {
            return hold("policy_record_invalid", "policy record failed validation");
        }
        if record.owner_id != input.policy_owner_id {
            return hold(
                "owner_mismatch",
                "policy record is outside the configured policy-owner scope",
            );
        }
        if !seen_policy_ids.insert(record.policy_id.as_str()) {
            return hold(
                "policy_snapshot_duplicate",
                "policy snapshot contains duplicate policy identifiers",
            );
        }
    }
    for association in &input.tag_associations {
        if association.validate().is_err()
            || association.plugin_id != input.operation.plugin_id
            || association.method_key != input.operation.method_key
            || association.schema_hash != input.operation.schema_hash
        {
            return hold(
                "tag_association_mismatch",
                "tag association does not match the resolved sealed operation",
            );
        }
    }
    if let Some(tag) = &input.resolved_tag {
        if tag.validate().is_err() {
            return hold(
                "resolved_tag_invalid",
                "resolved tag failed registry validation",
            );
        }
        if !input
            .tag_associations
            .iter()
            .any(|association| association.tag_id == tag.tag_id)
        {
            return hold(
                "resolved_tag_unassociated",
                "resolved tag is not associated with the sealed operation",
            );
        }
        if input
            .classification
            .as_ref()
            .and_then(|proposal| proposal.tag.as_deref())
            .is_some_and(|proposed| proposed != tag.name)
        {
            return hold(
                "classification_resolution_mismatch",
                "resolved registry tag does not match the proposed label",
            );
        }
    }
    if input.classification.is_some() && input.resolved_tag.is_none() {
        return unresolved(
            "classification_tag_unresolved",
            "proposed classifier tag has no registry-resolved identity",
        );
    }
    // Explicit method denial wins before unresolved mappings on other rules.
    if snapshot.records.iter().any(|record| record.active && matches!(&record.rule,
        PolicyRule::DenyMethod { plugin_id, method_key, .. } if plugin_id == &input.operation.plugin_id && method_key == &input.operation.method_key)) {
        return GateResult { outcome: GateOutcome::Denied, rule_revision: Some(snapshot.rule_revision), diagnostic: Some(GateDiagnostic { code: "method_denied".into(), detail: "owner policy denies this operation".into() }) };
    }
    let mut applicable = Vec::new();
    for record in snapshot.records.iter().filter(|record| record.active) {
        let applies = match &record.rule {
            PolicyRule::DenyMethod { .. } => false,
            PolicyRule::TagConstraint { tag_id, .. } => {
                if !input
                    .tag_associations
                    .iter()
                    .any(|association| association.tag_id == *tag_id)
                {
                    false
                } else if input.classification.is_none() || input.resolved_tag.is_none() {
                    return hold(
                        "classification_unresolved",
                        "tag policy cannot be evaluated without a resolved numeric tag id",
                    );
                } else {
                    input.resolved_tag.as_ref().map(|tag| tag.tag_id) == Some(*tag_id)
                }
            }
            PolicyRule::EgressRule { .. } => {
                input.requested_effect == RequestedEffect::Egress
                    && record
                        .canonical_mappings
                        .iter()
                        .any(|mapping| mapping.subid == input.operation.subid)
            }
        };
        if !applies {
            continue;
        }
        let matching_mappings = record
            .canonical_mappings
            .iter()
            .filter(|mapping| mapping.subid == input.operation.subid)
            .collect::<Vec<_>>();
        if matching_mappings.is_empty() {
            return unresolved(
                "canonical_mapping_missing",
                "applicable policy has no Qdrant mapping reference for the resolved method subid",
            );
        }
        if matching_mappings.iter().any(|mapping| !mapping.resolved) {
            return hold(
                "canonical_mapping_unresolved",
                "applicable policy references an unresolved canonical Qdrant mapping",
            );
        }
        applicable.push(record);
    }
    let mut mapping_generation: Option<&str> = None;
    for record in &applicable {
        for mapping in record
            .canonical_mappings
            .iter()
            .filter(|mapping| mapping.subid == input.operation.subid)
        {
            if mapping_generation
                .is_some_and(|generation| generation != mapping.generation.as_str())
            {
                return hold(
                    "canonical_mapping_generation_mismatch",
                    "applicable policies resolve through different Qdrant mapping generations",
                );
            }
            mapping_generation.get_or_insert(mapping.generation.as_str());
        }
    }
    if snapshot
        .marker
        .as_ref()
        .is_some_and(|marker| marker.requires_policy)
        && applicable.is_empty()
    {
        return unresolved(
            "applicable_policy_missing",
            "protected method has no applicable owner policy",
        );
    }
    let mut egress_permitted = false;
    for record in applicable {
        match &record.rule {
            PolicyRule::DenyMethod { .. } => {
                unreachable!("matching deny rules return before mapping checks")
            }
            PolicyRule::TagConstraint { disposition, .. } => {
                let violates = match disposition {
                    TagDisposition::LocalOnly => input.requested_effect == RequestedEffect::Egress,
                    TagDisposition::RequiresResidualValidation => {
                        input.requested_effect == RequestedEffect::Egress
                            && !input.residual_validation_passed
                    }
                };
                if violates {
                    return GateResult {
                        outcome: GateOutcome::Denied,
                        rule_revision: Some(snapshot.rule_revision),
                        diagnostic: Some(GateDiagnostic {
                            code: "tag_constraint".into(),
                            detail: "requested effect violates the registered tag constraint"
                                .into(),
                        }),
                    };
                }
            }
            PolicyRule::EgressRule {
                destination_class,
                allowed_provider_routes,
                required_policy_revision,
            } => {
                if input.destination_class.as_deref() != Some(destination_class.as_str())
                    || input
                        .provider_route
                        .as_ref()
                        .is_none_or(|route| !allowed_provider_routes.contains(route))
                    || *required_policy_revision != snapshot.rule_revision
                {
                    return GateResult {
                        outcome: GateOutcome::Denied,
                        rule_revision: Some(snapshot.rule_revision),
                        diagnostic: Some(GateDiagnostic {
                            code: "egress_policy_denied".into(),
                            detail: "destination, route, or policy revision is not permitted"
                                .into(),
                        }),
                    };
                }
                egress_permitted = true;
            }
        }
    }
    if input.requested_effect == RequestedEffect::Egress && !egress_permitted {
        return hold(
            "egress_policy_missing",
            "egress requires an applicable owner policy rule",
        );
    }
    GateResult {
        outcome: match input.requested_effect {
            RequestedEffect::Local => GateOutcome::AuthorizedLocal,
            RequestedEffect::Egress => GateOutcome::AuthorizedEgress,
        },
        rule_revision: Some(snapshot.rule_revision),
        diagnostic: None,
    }
}

/// Re-evaluate from current verified context; stale approvals are never reused.
pub fn recheck_before_dispatch(previous: &GateInput, current: &GateInput) -> GateResult {
    if previous.caller != current.caller || previous.operation != current.operation {
        return GateResult {
            outcome: GateOutcome::Hold,
            rule_revision: None,
            diagnostic: Some(GateDiagnostic {
                code: "context_changed".into(),
                detail: "caller or operation changed while queued".into(),
            }),
        };
    }
    let previous_revision = previous.policy_snapshot.as_ref().map(|snapshot| {
        (
            snapshot.owner_id.as_str(),
            snapshot.rule_revision,
            snapshot.marker.as_ref().map(|marker| marker.revision),
        )
    });
    let current_revision = current.policy_snapshot.as_ref().map(|snapshot| {
        (
            snapshot.owner_id.as_str(),
            snapshot.rule_revision,
            snapshot.marker.as_ref().map(|marker| marker.revision),
        )
    });
    if previous_revision != current_revision {
        return GateResult {
            outcome: GateOutcome::Hold,
            rule_revision: current
                .policy_snapshot
                .as_ref()
                .map(|snapshot| snapshot.rule_revision)
                .filter(|revision| *revision > 0),
            diagnostic: Some(GateDiagnostic {
                code: "policy_revision_changed".into(),
                detail: "policy or protected-method marker revision changed while queued".into(),
            }),
        };
    }
    evaluate_gate(current)
}
