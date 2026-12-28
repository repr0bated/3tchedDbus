//! The UI gallery and the active chat Canvas catalog, owned by json_render.
//!
//! A *candidate* is a canvas a human kept from a chat reply (normally UI
//! render mode). Candidates are private to the principal who saved them and
//! unbounded: the store keeps one row each and reads them a page at a time.
//!
//! The *catalog* is system-wide: a promoted candidate becomes an entry every
//! human can read, and the normal chat modes compose from it. Promotion
//! copies the validated canvas; the candidate keeps a link to its entry.
//! Retiring an entry removes it from the active catalog without deleting its
//! record. Reusable composites are data-only definitions; a replacement
//! version links its predecessor so retiring the replacement can restore it.
//! Native types still need UI code and a profile import.
//!
//! This module is the contract: typed inputs and outputs, their checks and
//! the method declarations. MutationEngine owns identity, grants, the
//! durable store and canvas validation against the sealed profile.
use anyhow::{Result, ensure};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

pub const GALLERY_CAPABILITY: &str = "json_render.gallery";
pub const PROMOTE_CAPABILITY: &str = "json_render.promote";
pub const MAX_TITLE_BYTES: usize = 200;
pub const MAX_DESCRIPTION_BYTES: usize = 2000;
pub const MAX_PROMPT_BYTES: usize = 8 * 1024;
pub const DEFAULT_PAGE: u32 = 50;
pub const MAX_PAGE: u32 = 100;
/// Chat modes a candidate can come from (the UI's ChatMode).
pub const MODES: [&str; 6] = [
    "personal",
    "project",
    "control_plane",
    "accountability",
    "notebook_lm",
    "ui_render",
];

pub const METHODS: [&str; 8] = [
    "save_candidate",
    "list_candidates",
    "get_candidate",
    "delete_candidate",
    "promote_candidate",
    "list_catalog",
    "get_catalog_entry",
    "retire_catalog_entry",
];

pub fn is_gallery_method(method: &str) -> bool {
    METHODS.contains(&method)
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveCandidateInput {
    pub name: String,
    pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"code_schema","ip":[160,850],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a297218938df7b10fa8819a4a58dfbc2a490d5e04cd953bc89508b1e4ed6356","st":[65,840,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// A canvas `{root, elements}` or a reusable `{name, description, props_schema, expansion, slots:["default"]}` matching the envelope. Reusable definitions require empty source and compiled output, and no relations.
    pub spec: Value,
    pub svelte_source: String,
    pub compiled_output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cozo_relations: Option<std::collections::BTreeMap<String, Vec<Value>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CandidateRefInput {
    pub candidate_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PageInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d6cb894d7e089305a0c2e6023fe0557aa25b2e879a01ad5a3149dda57bdddf1","st":[57,710,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Return items older than this ID (the previous page's `next_before`).
    #[serde(default)]
    pub before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ff7dd69392cd4a35bfaf53585af745af93359a376f7f4ae6b74f50be7ff90912","st":[8,890,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Page size; 0 means the default.
    #[serde(default)]
    pub limit: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogPageInput {
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub limit: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce6d64c467599323a15dbb405cc33ee42115d3efe77240f388c8ee6e102f9c56","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Include retired entries.
    #[serde(default)]
    pub include_retired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PromoteInput {
    pub candidate_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntryRefInput {
    pub entry_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetireInput {
    pub entry_id: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"68dcbfcc1b5ffa671f57eb4e2ba77da18779ec8cb256fb21bf922cc4a1716803","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_4","chunk_sha256":"375e19f7efd25d1203322ddc04fcb64980b66a5857debb30029d4d59d0fb1d33","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"identity_access","pii":[1140,530]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"72b4e5088e71f4bf7afa8362c6b9b1922d6194a2604a8a7340d5e890c3068ad8","st":[72,950,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[70,940],"pii":[470,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a65b16f391821056ad2417d471985f3be502a28e9d34c0b3838dbfb5b685e412","st":[66,850,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[80,930],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"08a28eb8a5a50c24734c3cd0e4bf9d0f9df428cf3f8e9f238aed9429ce81042e","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"code_schema","ip":[260,750],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"124ee4e4a21f162e21be310a00f65f49e4d7ed3e45f88ae1d8bb0e71d8042f1d","st":[65,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub spec: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"code_schema","ip":[240,760],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ddb5b60b1ea874b00c193f2e5d3055f11c829613cab769af4a51dd2b2b4ddeac","st":[63,990,3],"unstructured":"yes","semantic_type_hint":"source_code"} */ pub svelte_source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"code_schema","ip":[230,770],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"5b3b6fabb523eff8c0b9622fe8fc4fd5d9c6a8a003986f380e3fa4ec6d727ded","st":[63,510,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub compiled_output: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_16","chunk_sha256":"87f1cb943e4777ec3eae8c92177282f88164c7a8ba7b833922ed075bb13efb28","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":590,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"0fcdd5113faececbd685e975dc8917547c7a4bbd07f27d3dde62f441206cd179","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ /// sha256 of the canonical element content.
    pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_dd3833fdbd2e2c9fa867f51e_structured-v3_3","chunk_sha256":"d4886d2f5f473ca95ba5979a340273103882c11af099b3dabbfbaeab716de106","source_sha256":"ce5af374558db3aebcf0e200750b1367d53e3284d4eccddd8005cdf12897b531","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-signing/v1.md","version_id":"ver_dd3833fdbd2e2c9fa867f51e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":470,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"a3913c5142dc50551f6e171de5af9e86ca3f1540dc1ca4e8345b9546f0c4316f","st":[26,1000,3],"unstructured":"unresolved","semantic_type_hint":"hash_digest"} */ /// sha256 of the canonical json-render spec. Kept so the existing store index still matches the canvas.
    pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[60,940],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"ed46149bd714441fc5dd1d3c16c2bda4dcb87fd146183f76a6df98a8e4610acd","st":[35,760,3],"unstructured":"yes","semantic_type_hint":"map"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cozo_relations: Option<std::collections::BTreeMap<String, Vec<Value>>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[50,960],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"54f10f5371cf212bee1df0d082d9a40e0d4dc2267bfde420a702155d11f42631","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ /// The chat Canvas profile export the spec was validated against.
    pub profile_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"structural_metadata","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f7cef59a171bc606542c17c62333b01d0109c1c2909d124da96edc9f14d26d6b","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"dbb1b8f0b7525884c7273220692a1683ba0ca74960fe0ead17e5a66cd82d74f8","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default)]
    pub promoted_entry_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CandidateSummary {
    /// Present only on reusable definitions. Ordinary gallery copy is not search context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composite_description: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7cba2bcb19a2e5933d4b3ffb1bbd0b24817ce479213cd8678023e530e74a851c","st":[57,870,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[60,950],"pii":[580,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"612a954a451b481c38cb6d1dda243ef6b8306f56a0a4f75ba7a56db628b506de","st":[66,910,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"18f61508b43e63db9fd1d11260f00a57ec749c221999cda63f3b5c1aa5d16343","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"d1f774102d6391af1a4832fb5a9a8df243115690106b77dc95d9a4537b91e9cc","st":[26,990,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"74941ebfdd244a5f75244ba7fd641fa511a0c3823469a2ce43cb5dcc2419a9e7","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c6dda344def2824aec91af19ec47fe98c5517c0783b45f76f9f5db13a30d9e40","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(default)]
    pub promoted_entry_id: Option<String>,
}

impl From<&Candidate> for CandidateSummary {
    fn from(candidate: &Candidate) -> Self {
        Self {
            candidate_id: candidate.candidate_id.clone(),
            name: candidate.name.clone(),
            composite_description: is_definition(&candidate.spec).then(|| candidate.description.clone()),
            content_hash: candidate.content_hash.clone(),
            spec_hash: candidate.spec_hash.clone(),
            created_at: candidate.created_at.clone(),
            promoted_entry_id: candidate.promoted_entry_id.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CandidateOutput {
    pub candidate: Candidate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CandidatePage {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[110,890],"pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c68e2d6dccae4f517afb01dae5f1f2c70fe2f0cfece3cb4430dec6b843dcd8a8","st":[3,980,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Newest first.
    pub candidates: Vec<CandidateSummary>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"structural_metadata","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"9c76c841a7e3d8a77fe0b0a4f61f94952bb8ba38c81fb2b3ae2a878e03d7bc29","st":[24,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Pass as `before` for the next page; absent on the last page.
    #[serde(default)]
    pub next_before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4d017ea711398a8999dbcf498847dc2f01774254089a6bf5d1dbadc0f5ae4762","st":[8,950,3],"unstructured":"no","semantic_type_hint":"count"} */ /// All of the caller's candidates.
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeletedOutput {
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntry {
    /// The version displaced by this publication; assigned by the gallery owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_entry_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8b227e4c073ec302952442671a33a0aa1026d208a07ef354cbb44b1c15a80f7d","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub entry_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[50,960],"pii":[310,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c50f6f55cd2fe8a56caf337dc91373d73c856bf34473a33dffa6054d4af84b6a","st":[66,890,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[90,920],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"acd9326afc8a333417f0c3944c0656b858d0a301cf657055c9f5d6b4460d24be","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[150,850],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d466e0e989e7cad17ce6c8646124582db6bec94ee39e53b17583a53c71b26479","st":[6,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub spec: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"code_schema","ip":[290,700],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"80f9326a38742d9175b6ae29e19d424b7c63b58d6bfa31159f5b998122feff6a","st":[63,990,3],"unstructured":"yes","semantic_type_hint":"source_code"} */ pub svelte_source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"code_schema","ip":[190,810],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c5ab66793671de89c06bbd268188cad1dab6ccd1c04a37c786a8ccfc98df977c","st":[6,680,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ pub compiled_output: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[30,980],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"954a6cedae21642c520c1306ed8be9e4865d55f51dbbc0f7c3f644f59aec7c97","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[30,980],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"4a8697528f958efcbdc8da321ca8139ff22879032ed5e3e29556218948acefd2","st":[26,990,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[40,960],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"1c0e410eccb213f33a5fb788d051732a168821f88bcfd2423e2a87f3d2c7cfeb","st":[35,740,3],"unstructured":"yes","semantic_type_hint":"map"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cozo_relations: Option<std::collections::BTreeMap<String, Vec<Value>>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"9a9667d6e208b79198704cc0082d3dd17f6603f71511ad4d358d834ba1785306","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub profile_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"f6659c387409a554f5bcdaafa747c9c24f728e734caca5075a2d7d3b1379a5dd","st":[57,890,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub from_candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"compliance_audit","ip":[30,980],"pii":[1170,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"0dd68201a3857404f308a7fe5ca837f3173ff1553c9003ae184c7784ec308cb6","st":[72,720,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ pub promoted_by: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"219c83bde9d139c04cbf8956ff80a5a55b0d6dd17551571aac7558f30f6c5ad1","st":[68,970,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub promoted_at: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_43f10689b5feec4ac12350c9_structured-v3_0","chunk_sha256":"80bee07524c71cac4e21264a32a8aba9ce64aba271b0de17c0d28591eba8d6f1","source_sha256":"46298613cfdfdc10539c046429dda4c11f0f19dfe5dbd365680ecc21cd2734b0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/fuzz/corpus/oscal_load/minimal_catalog.json","version_id":"ver_43f10689b5feec4ac12350c9"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":410,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"0347e42a5b7ddbce5610323bf3cc3306f6065b93939328fa1ca7eea547cc4166","st":[64,960,1],"unstructured":"no","semantic_type_hint":"status"} */ /// `active` or `retired`.
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"54648872201003d9f87d5bff20a3813fd340d6c63e771bf170c463a73f8e343c","st":[68,990,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ #[serde(default)]
    pub retired_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[20,990],"pii":[490,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"2fd0fdf2f44ef225670723519ee51a03196222f7c1db9d26a37880a3236b1dd2","st":[72,760,3],"unstructured":"yes","semantic_type_hint":"user_identifier"} */ #[serde(default)]
    pub retired_by: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[50,950],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"d30253305b9a782d5bb8dabc0030479a8d75b4a7027c8a384e536b53306d93a0","st":[14,800,3],"unstructured":"yes","semantic_type_hint":"description"} */ #[serde(default)]
    pub retire_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntrySummary {
    /// Present only on reusable definitions, never on ordinary gallery canvases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composite_description: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5acadbf22bae7257ad2d02bda836eb358b24920e97bd429c81f2391ed259627e","st":[57,840,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub entry_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[70,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6763d647a47a86b84c3521c69bc65fd95b7793eb24072e782302affe6a9bd43","st":[66,770,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[100,910],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"d38143fd8e9e7926ae75112ff30401b0b06e178454e73c02663013c9c677e030","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[60,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"d619dbc86a96f9771f16e7a7467b5947b5323a2bf091eee571356b25d7960654","st":[26,990,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"49b47884ff38c3bf6bbba67425b77dd1c6816f7ad0ca3375fbde44fdac3ddd75","st":[68,980,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub promoted_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1c2c7295841e434757f24efce9cadf927436c2308f7918eece3e49ea625a6d23","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
}

impl From<&CatalogEntry> for CatalogEntrySummary {
    fn from(entry: &CatalogEntry) -> Self {
        Self {
            entry_id: entry.entry_id.clone(),
            name: entry.name.clone(),
            composite_description: is_definition(&entry.spec).then(|| entry.description.clone()),
            description: entry.description.clone(),
            spec_hash: entry.spec_hash.clone(),
            promoted_at: entry.promoted_at.clone(),
            status: entry.status.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntryOutput {
    pub entry: CatalogEntry,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogPage {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[220,800],"pii":[160,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7e45298402dd99c2ae00dcf6ba891c7f1752a562909b16d505661f58a25a3575","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Newest promotion first.
    pub entries: Vec<CatalogEntrySummary>,
    #[serde(default)]
    pub next_before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"922971955924508a74f20eb7784072e3fcfd0c318ec17d236e024f3279ec464b","st":[8,990,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Active entries (all entries when retired ones are included).
    pub total: u64,
}

fn text(what: &str, value: &str, minimum: usize, maximum: usize, multiline: bool) -> Result<()> {
    ensure!(
        value.len() >= minimum && value.len() <= maximum && value.trim() == value,
        "{what} must be {minimum} to {maximum} bytes without surrounding whitespace"
    );
    ensure!(
        !value
            .chars()
            .any(|ch| ch.is_control() && !(multiline && ch == '\n')),
        "{what} contains control characters"
    );
    Ok(())
}

pub fn validate_uuid_v7(what: &str, value: &str) -> Result<()> {
    let parsed =
        uuid::Uuid::parse_str(value).map_err(|_| anyhow::anyhow!("{what} is not a UUID"))?;
    ensure!(
        parsed.get_version_num() == 7 && parsed.hyphenated().to_string() == value,
        "{what} must be a canonical UUIDv7"
    );
    Ok(())
}

pub fn validate_hash(what: &str, value: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{what} must be a sha256 hex digest"
    );
    Ok(())
}

fn validate_time(what: &str, value: &str) -> Result<()> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map_err(|_| anyhow::anyhow!("{what} must be an RFC 3339 time"))?;
    Ok(())
}

pub fn validate_title(title: &str) -> Result<()> {
    text("title", title, 1, MAX_TITLE_BYTES, false)
}

pub fn validate_name(name: &str) -> Result<()> {
    text("catalog name", name, 1, MAX_TITLE_BYTES, false)
}

pub fn validate_description(description: &str) -> Result<()> {
    text("description", description, 0, MAX_DESCRIPTION_BYTES, true)
}

pub fn validate_reason(reason: &str) -> Result<()> {
    text("retire reason", reason, 0, MAX_DESCRIPTION_BYTES, true)
}

pub fn validate_mode(mode: &str) -> Result<()> {
    ensure!(MODES.contains(&mode), "unknown chat mode {mode:?}");
    Ok(())
}

pub fn validate_prompt(prompt: Option<&str>) -> Result<()> {
    if let Some(prompt) = prompt {
        ensure!(
            !prompt.is_empty() && prompt.len() <= MAX_PROMPT_BYTES,
            "prompt must be 1 to {MAX_PROMPT_BYTES} bytes"
        );
        ensure!(
            !prompt
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t')),
            "prompt contains control characters"
        );
    }
    Ok(())
}

/// The effective page size of a request.
pub fn page_limit(limit: u32) -> Result<usize> {
    ensure!(limit <= MAX_PAGE, "page limit exceeds {MAX_PAGE}");
    Ok(if limit == 0 { DEFAULT_PAGE } else { limit } as usize)
}

/// Deterministic JSON bytes: object keys sorted at every level.
pub fn canonical_json(value: &Value) -> Vec<u8> {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut keys: Vec<_> = object.keys().collect();
                keys.sort();
                Value::Object(
                    keys.into_iter()
                        .map(|key| (key.clone(), sorted(&object[key])))
                        .collect(),
                )
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_vec(&sorted(value)).expect("JSON values serialize")
}

/// `sha256(canonical(spec))`.
pub fn spec_hash(spec: &Value) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(canonical_json(spec)))
}

/// `sha256` of the element content that promotion must copy byte-for-byte.
pub fn content_hash(
    name: &str,
    description: &str,
    spec: &Value,
    svelte_source: &str,
    compiled_output: &str,
    cozo_relations: &Option<std::collections::BTreeMap<String, Vec<Value>>>,
) -> String {
    let relations = cozo_relations
        .as_ref()
        .map(|relations| serde_json::to_value(relations).expect("cozo relations serialize"))
        .unwrap_or(Value::Null);
    spec_hash(&serde_json::json!({
        "name": name,
        "description": description,
        "spec": spec,
        "svelte_source": svelte_source,
        "compiled_output": compiled_output,
        "cozo_relations": relations,
    }))
}

fn is_definition(spec: &Value) -> bool {
    spec.get("expansion").is_some()
}

/// Dispatch on the spec, not on whether source happens to be empty. A plain
/// canvas cannot opt out of ordinary source or sealed profile requirements.
pub fn validate_gallery_spec(
    validator: &super::chat_canvas::ChatCanvasValidator,
    spec: &Value,
) -> Result<()> {
    if is_definition(spec) {
        super::pending::validate_definition(validator, spec)
    } else {
        validator.validate(spec)
    }
}

fn validate_content(
    name: &str,
    description: &str,
    spec: &Value,
    svelte_source: &str,
    compiled_output: &str,
    has_relations: bool,
) -> Result<()> {
    validate_name(name)?;
    validate_description(description)?;
    if is_definition(spec) {
        ensure!(
            super::pending::definition_metadata(spec)? == (name, description),
            "gallery name and description must match the composite"
        );
        ensure!(
            svelte_source.is_empty() && compiled_output.is_empty() && !has_relations,
            "a composite requires empty source and compiled output, and no backend relations"
        );
    } else {
        text("svelte source", svelte_source, 1, 1_048_576, true)?;
        text("compiled output", compiled_output, 1, 1_048_576, true)?;
    }
    Ok(())
}

impl SaveCandidateInput {
    /// Identity, time, IDs and hashes come from the admitted call, not the model.
    pub fn into_candidate(
        self,
        validator: &super::chat_canvas::ChatCanvasValidator,
        principal_id: String,
    ) -> Result<Candidate> {
        ensure!(
            !principal_id.is_empty() && principal_id.len() <= 512,
            "invalid candidate principal"
        );
        validate_hash("profile_sha256", &validator.profile().evidence.profile_sha256)?;
        validate_gallery_spec(validator, &self.spec)?;
        validate_content(
            &self.name,
            &self.description,
            &self.spec,
            &self.svelte_source,
            &self.compiled_output,
            self.cozo_relations.is_some(),
        )?;
        let candidate = Candidate {
            candidate_id: uuid::Uuid::now_v7().to_string(),
            principal_id,
            content_hash: content_hash(
                &self.name,
                &self.description,
                &self.spec,
                &self.svelte_source,
                &self.compiled_output,
                &self.cozo_relations,
            ),
            spec_hash: spec_hash(&self.spec),
            name: self.name,
            description: self.description,
            spec: self.spec,
            svelte_source: self.svelte_source,
            compiled_output: self.compiled_output,
            cozo_relations: self.cozo_relations,
            profile_sha256: validator.profile().evidence.profile_sha256.clone(),
            created_at: chrono::Utc::now().to_rfc3339(),
            promoted_entry_id: None,
        };
        Ok(candidate)
    }
}

impl Candidate {
    /// Called on the owner's validated durable row inside the promotion transaction.
    pub fn into_entry(self, validator: &super::chat_canvas::ChatCanvasValidator) -> Result<CatalogEntry> {
        validate_gallery_spec(validator, &self.spec)?;
        Ok(CatalogEntry {
            entry_id: uuid::Uuid::now_v7().to_string(),
            previous_entry_id: None,
            name: self.name,
            description: self.description,
            spec: self.spec,
            svelte_source: self.svelte_source,
            compiled_output: self.compiled_output,
            content_hash: self.content_hash,
            spec_hash: self.spec_hash,
            cozo_relations: self.cozo_relations,
            profile_sha256: validator.profile().evidence.profile_sha256.clone(),
            from_candidate_id: self.candidate_id,
            promoted_by: self.principal_id,
            promoted_at: chrono::Utc::now().to_rfc3339(),
            status: "active".into(),
            retired_at: None,
            retired_by: None,
            retire_reason: None,
        })
    }
}

/// Structural checks of a stored candidate; the canvas itself is checked
/// against the sealed profile by the caller.
pub fn validate_candidate(candidate: &Candidate) -> Result<()> {
    validate_uuid_v7("candidate_id", &candidate.candidate_id)?;
    ensure!(
        !candidate.principal_id.is_empty() && candidate.principal_id.len() <= 512,
        "invalid candidate principal"
    );
    validate_content(
        &candidate.name,
        &candidate.description,
        &candidate.spec,
        &candidate.svelte_source,
        &candidate.compiled_output,
        candidate.cozo_relations.is_some(),
    )?;
    validate_hash("content_hash", &candidate.content_hash)?;
    ensure!(
        content_hash(
            &candidate.name,
            &candidate.description,
            &candidate.spec,
            &candidate.svelte_source,
            &candidate.compiled_output,
            &candidate.cozo_relations,
        ) == candidate.content_hash,
        "candidate content differs from its content_hash"
    );
    validate_hash("spec_hash", &candidate.spec_hash)?;
    validate_hash("profile_sha256", &candidate.profile_sha256)?;
    ensure!(
        spec_hash(&candidate.spec) == candidate.spec_hash,
        "candidate spec differs from its spec_hash"
    );
    validate_time("created_at", &candidate.created_at)?;
    if let Some(entry) = &candidate.promoted_entry_id {
        validate_uuid_v7("promoted_entry_id", entry)?;
    }
    Ok(())
}

pub fn validate_entry(entry: &CatalogEntry) -> Result<()> {
    validate_uuid_v7("entry_id", &entry.entry_id)?;
    validate_uuid_v7("from_candidate_id", &entry.from_candidate_id)?;
    validate_content(
        &entry.name,
        &entry.description,
        &entry.spec,
        &entry.svelte_source,
        &entry.compiled_output,
        entry.cozo_relations.is_some(),
    )?;
    if let Some(previous) = &entry.previous_entry_id {
        validate_uuid_v7("previous_entry_id", previous)?;
        ensure!(
            is_definition(&entry.spec) && previous != &entry.entry_id,
            "only a new composite version can reference a predecessor"
        );
    }
    validate_hash("content_hash", &entry.content_hash)?;
    ensure!(
        content_hash(
            &entry.name,
            &entry.description,
            &entry.spec,
            &entry.svelte_source,
            &entry.compiled_output,
            &entry.cozo_relations,
        ) == entry.content_hash,
        "catalog entry content differs from its content_hash"
    );
    validate_hash("spec_hash", &entry.spec_hash)?;
    validate_hash("profile_sha256", &entry.profile_sha256)?;
    ensure!(
        spec_hash(&entry.spec) == entry.spec_hash,
        "catalog entry spec differs from its spec_hash"
    );
    ensure!(
        !entry.promoted_by.is_empty() && entry.promoted_by.len() <= 512,
        "invalid catalog promoter"
    );
    validate_time("promoted_at", &entry.promoted_at)?;
    match entry.status.as_str() {
        "active" => ensure!(
            entry.retired_at.is_none()
                && entry.retired_by.is_none()
                && entry.retire_reason.is_none(),
            "an active catalog entry has no retirement"
        ),
        "retired" => {
            validate_time(
                "retired_at",
                entry
                    .retired_at
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("a retired entry records when"))?,
            )?;
            ensure!(
                entry
                    .retired_by
                    .as_deref()
                    .is_some_and(|by| !by.is_empty() && by.len() <= 512),
                "a retired entry records who retired it"
            );
            validate_reason(entry.retire_reason.as_deref().unwrap_or_default())?;
        }
        _ => anyhow::bail!("catalog entry status must be active or retired"),
    }
    Ok(())
}

pub(crate) fn declare_methods(schema: &mut PluginSchema) {
    macro_rules! method {
        ($name:literal, $input:ty, $output:ty, $effect:ident, $idem:literal, $cap:expr, $subid:literal) => {
            schema.methods.insert(
                $name.into(),
                method_decl_from_schemars_with_output::<$input, $output>(
                    $name,
                    SideEffect::$effect,
                    $idem,
                    $cap,
                    $subid,
                ),
            );
        };
    }
    method!(
        "save_candidate",
        SaveCandidateInput,
        CandidateOutput,
        Mutation,
        false,
        GALLERY_CAPABILITY,
        "exp.software.plugin.json-render.gallery.save@v1"
    );
    method!(
        "list_candidates",
        PageInput,
        CandidatePage,
        Read,
        true,
        GALLERY_CAPABILITY,
        "obs.software.plugin.json-render.gallery.list@v1"
    );
    method!(
        "get_candidate",
        CandidateRefInput,
        CandidateOutput,
        Read,
        true,
        GALLERY_CAPABILITY,
        "obs.software.plugin.json-render.gallery.get@v1"
    );
    method!(
        "delete_candidate",
        CandidateRefInput,
        DeletedOutput,
        Mutation,
        true,
        GALLERY_CAPABILITY,
        "exp.software.plugin.json-render.gallery.delete@v1"
    );
    method!(
        "promote_candidate",
        PromoteInput,
        CatalogEntryOutput,
        Mutation,
        false,
        PROMOTE_CAPABILITY,
        "exp.software.plugin.json-render.catalog.promote@v1"
    );
    method!(
        "list_catalog",
        CatalogPageInput,
        CatalogPage,
        Read,
        true,
        GALLERY_CAPABILITY,
        "obs.software.plugin.json-render.catalog.list@v1"
    );
    method!(
        "get_catalog_entry",
        CatalogEntryRefInput,
        CatalogEntryOutput,
        Read,
        true,
        GALLERY_CAPABILITY,
        "obs.software.plugin.json-render.catalog.get@v1"
    );
    method!(
        "retire_catalog_entry",
        RetireInput,
        CatalogEntryOutput,
        Mutation,
        true,
        PROMOTE_CAPABILITY,
        "exp.software.plugin.json-render.catalog.retire@v1"
    );
    schema.capabilities.insert(
        GALLERY_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: GALLERY_CAPABILITY.to_string(),
            description: "Grants: save_candidate, list_candidates, get_candidate, delete_candidate (the caller's own candidates), list_catalog, get_catalog_entry.".to_string(),
        },
    );
    schema.capabilities.insert(
        PROMOTE_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: PROMOTE_CAPABILITY.to_string(),
            description: "Grants: promote_candidate (the caller's own candidates into the system catalog), retire_catalog_entry.".to_string(),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn candidate() -> Candidate {
        let spec = json!({"root": "a", "elements": {"a": {"type": "text", "props": {"text": "x", "className": null}}}});
        let name = "Proposal";
        let description = "A status page";
        let svelte_source = "<p>status</p>";
        let compiled_output = "function Status() { return null; }";
        let spec_hash = spec_hash(&spec);
        Candidate {
            candidate_id: uuid::Uuid::now_v7().to_string(),
            principal_id: "did:op:human:one".into(),
            name: name.into(),
            description: description.into(),
            spec,
            svelte_source: svelte_source.into(),
            compiled_output: compiled_output.into(),
            content_hash: content_hash(
                name,
                description,
                &json!({"root": "a", "elements": {"a": {"type": "text", "props": {"text": "x", "className": null}}}}),
                svelte_source,
                compiled_output,
                &None,
            ),
            spec_hash,
            cozo_relations: None,
            profile_sha256: "a".repeat(64),
            created_at: chrono::Utc::now().to_rfc3339(),
            promoted_entry_id: None,
        }
    }

    #[test]
    fn spec_hash_ignores_key_order() {
        let one = json!({"root": "a", "elements": {"a": {"type": "text", "props": {"text": "x", "className": null}}}});
        let two = json!({"elements": {"a": {"props": {"className": null, "text": "x"}, "type": "text"}}, "root": "a"});
        assert_eq!(spec_hash(&one), spec_hash(&two));
    }

    #[test]
    fn candidate_checks() {
        validate_candidate(&candidate()).unwrap();
        let mut tampered = candidate();
        tampered.spec["root"] = json!("b");
        assert!(validate_candidate(&tampered).is_err());
        let mut name = candidate();
        name.name = " padded".into();
        assert!(validate_candidate(&name).is_err());
        let mut v4 = candidate();
        v4.candidate_id = uuid::Uuid::new_v4().to_string();
        assert!(validate_candidate(&v4).is_err());
    }

    #[test]
    fn entry_status_must_match_retirement() {
        let candidate = candidate();
        let mut entry = CatalogEntry {
            entry_id: uuid::Uuid::now_v7().to_string(),
            previous_entry_id: None,
            name: candidate.name.clone(),
            description: candidate.description.clone(),
            spec: candidate.spec.clone(),
            svelte_source: candidate.svelte_source.clone(),
            compiled_output: candidate.compiled_output.clone(),
            content_hash: candidate.content_hash.clone(),
            spec_hash: candidate.spec_hash.clone(),
            cozo_relations: candidate.cozo_relations.clone(),
            profile_sha256: candidate.profile_sha256.clone(),
            from_candidate_id: candidate.candidate_id.clone(),
            promoted_by: candidate.principal_id.clone(),
            promoted_at: chrono::Utc::now().to_rfc3339(),
            status: "active".into(),
            retired_at: None,
            retired_by: None,
            retire_reason: None,
        };
        validate_entry(&entry).unwrap();
        entry.status = "retired".into();
        assert!(validate_entry(&entry).is_err());
        entry.retired_at = Some(chrono::Utc::now().to_rfc3339());
        entry.retired_by = Some("did:op:human:one".into());
        validate_entry(&entry).unwrap();
        entry.status = "draft".into();
        assert!(validate_entry(&entry).is_err());
    }

    #[test]
    fn page_limits() {
        assert_eq!(page_limit(0).unwrap(), DEFAULT_PAGE as usize);
        assert_eq!(page_limit(MAX_PAGE).unwrap(), MAX_PAGE as usize);
        assert!(page_limit(MAX_PAGE + 1).is_err());
    }

    #[test]
    fn methods_are_declared_with_their_grants() {
        let schema = crate::state_plugins::json_render::json_render_schema();
        for method in METHODS {
            let declaration = schema.methods.get(method).unwrap();
            let expected = if matches!(method, "promote_candidate" | "retire_catalog_entry") {
                PROMOTE_CAPABILITY
            } else {
                GALLERY_CAPABILITY
            };
            assert_eq!(
                declaration.required_capability.as_deref(),
                Some(expected),
                "{method}"
            );
        }
        assert!(schema.capabilities.contains_key(GALLERY_CAPABILITY));
        assert!(schema.capabilities.contains_key(PROMOTE_CAPABILITY));
        assert!(schema.fields.contains_key("chat_canvas_profile"));
    }
}
