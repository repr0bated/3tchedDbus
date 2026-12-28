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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a53f3d246c0dd990aa6931b363f4f1e6dedc7ca46c1ca655eb7cf4451e8b1f06","st":[65,800,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// A canvas `{root, elements}` or a reusable `{name, description, props_schema, expansion, slots:["default"]}` matching the envelope. Reusable definitions require empty source and compiled output, and no relations.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"652a84189e0c3bc13933c3ef9a99e84e10795b0607ffa68ddf1c483b54497913","st":[24,800,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ /// Return items older than this ID (the previous page's `next_before`).
    #[serde(default)]
    pub before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"f56760e91cd260850522f0b63232770dd4c98b0f376bde430fc93bbbe3cfe419","st":[8,850,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Page size; 0 means the default.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"f682714c0d347b7ca4bb7d50bb9f2d28ed606d8e16ab1decd3563644fe511373","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Include retired entries.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"2a2908099761aca6937b676b2ae594632e9ff410649b10c4a0587d8cac781b7e","st":[24,800,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7ef845c24b2712169dd6af068a71b35801a2a1e99cc5ea93132a547a185257c9","st":[72,900,3],"unstructured":"no","semantic_type_hint":"user_identifier"} */ pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c9dcf77d6c571731cba9bd89e7465afac67c597382053b44ae3904a0dff06f9d","st":[66,650,3],"unstructured":"no","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a170505bc074875c2007835631b84bed7ca379acd2812d96a98ce2ef30fd162b","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d177db22f66b220aaa3bcf368f719a04eae32090476de58594d0821685d5faed","st":[6,750,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ pub spec: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"406754db7c24fc9dafca71956c23a0ee9ff2b0c1d0142b5c92c721b4d88ebcea","st":[63,950,3],"unstructured":"unresolved","semantic_type_hint":"source_code"} */ pub svelte_source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"8ba1fc8e74c738db4ea2a43ffe310f5b023d2a8e4666f44bd33b740ccb54efd1","st":[63,750,3],"unstructured":"unresolved","semantic_type_hint":"source_code"} */ pub compiled_output: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"8dc29522236289542fae3da266559744ad64f4e8ef7aad94bc212861bc1e6e62","st":[26,950,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ /// sha256 of the canonical element content.
    pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"c6787b489bcf6ad42f7244a26b0b83ea211b909dbc0c45a29971cc23789147a7","st":[26,950,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ /// sha256 of the canonical json-render spec. Kept so the existing store index still matches the canvas.
    pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3d519999c321d498df754679856f3c2efe664e6ee82e24e5c31b60495a627a5","st":[35,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cozo_relations: Option<std::collections::BTreeMap<String, Vec<Value>>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"42e88c6eb3fc4f9df9d0ade9f2a20b01b9005756b38b2d4c68ef45a4e09ffb8c","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ /// The chat Canvas profile export the spec was validated against.
    pub profile_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7b88fc2e4aa2093671d77f9bbad43da45c67af7f79beb52149708a4d0db5615a","st":[68,960,1],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"e76d1500b734b341462d5a37feace65d067e6b8b639744e800bb86b82acc6870","st":[57,700,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ #[serde(default)]
    pub promoted_entry_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CandidateSummary {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"9f20f1fa270ad66026061316dfce57a2cdbb7ed679064364e6a85419ed576d29","st":[14,900,3],"unstructured":"yes","semantic_type_hint":"description"} */ /// Present only on reusable definitions. Ordinary gallery copy is not search context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composite_description: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"dbe55ba00b7dd3973c34035267518544bbb1cabb05449ffd2d0b486f6a15e58f","st":[57,700,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b0a4e33a9e6a3f73745aafcec299db47dfcc937be23dbeef74c1b64e0f9c9e7b","st":[66,600,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"64681460a1b1b5e92ecdcc567611a5f55b1b2f7e9d582cbadf773623434ad2df","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"4ee316ea91c6538dcfaa3c8a89157c958835792edd69eace5c437c9bea00beb4","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2897e8455003e0528ee8d38c83b2cf60d3b4d1dbe24515147fd8459ca8f83f84","st":[68,960,1],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"182428baa6b6b083ed85100973e4ed1f61a392162975b1d70f70b7ed89ca8de8","st":[57,700,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ #[serde(default)]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"878f573da4147c47f53493f99998c3506c6742df492556e47f74fd0b7b90b5f8","st":[3,950,3],"unstructured":"no","semantic_type_hint":"collection"} */ /// Newest first.
    pub candidates: Vec<CandidateSummary>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"2a4df5ad6d431099173c1880b7efb4a2bc299c26ae6c73da52d09a43d24f9d56","st":[24,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Pass as `before` for the next page; absent on the last page.
    #[serde(default)]
    pub next_before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"3763c4ccbf638f1d470069cb2ea97d1df246f58852fcc5fea91a5a2224f6d7f3","st":[8,950,3],"unstructured":"no","semantic_type_hint":"count"} */ /// All of the caller's candidates.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"bed47bb088127ca1835e792dff4f506f169bf21800507d0b4202ae56929a752d","st":[57,750,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ /// The version displaced by this publication; assigned by the gallery owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_entry_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"174a84e6b1539abe6d41e84ebd493eb1494188a7a563e423c28c9ab02c8b3cd2","st":[57,800,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ pub entry_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c668fd546c45e0b61712aff6c5acd44a37f51e8330a331be966f8254b1409896","st":[24,600,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c59e794e148a3ade6f13da3306b0b3a5f19777bbb19c507a9b7ce902789ebad2","st":[14,960,1],"unstructured":"unresolved","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3ff5cf351de34e64d3aad8830bb3a25fcfb3e0fadb1cadd0e1454f95fb04304","st":[70,900,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub spec: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"46a764177dab260bc4a0100c6865eda27b7bd45bc2453ff1dad568790770915b","st":[63,950,3],"unstructured":"yes","semantic_type_hint":"source_code"} */ pub svelte_source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"6a287a6c3c6e4d95731509a417a64bd965648d42dd1b33a8a9f70394ea1c9a83","st":[63,550,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub compiled_output: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"1eaaf77d5c7460c9cfdd90d6871c8f00ee08f3d60812d770e9dd842ea51fb330","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"fec5711e3441cd71163384714040df5392220a041b7185760243bc2f4568af08","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"38abb67b361ae7bbadf007e5094b8b2681c8b48132777705619e7476b7c09bf9","st":[35,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cozo_relations: Option<std::collections::BTreeMap<String, Vec<Value>>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"07264b43e5462b544082fa9bb948cc362c108d19a819c2503cf6f581c9dcc8d5","st":[26,900,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub profile_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"547328c9c25c6f962bdb00cd8d196f5519b6f013b4fc96045c95102b6e7a7298","st":[24,750,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ pub from_candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"daf526868c2575bdcc2fdb4974f356ba2691cc48e0b01719951fac8866f31935","st":[72,700,3],"unstructured":"no","semantic_type_hint":"user_identifier"} */ pub promoted_by: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"5b64cd5532f5d9707bb7da05162f1ad8e16d91324f0d99dccedb7c08aeb885c5","st":[68,900,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub promoted_at: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"33f60e5a217d56885d64722b31756d122b2c0614cce883cc38401f2dbf9fed83","st":[64,960,1],"unstructured":"no","semantic_type_hint":"status"} */ /// `active` or `retired`.
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"ff07230cd55d01c59b40b3bebdf30e7a2856a9196c3cee41a67f3ffd4bf83ae4","st":[68,900,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ #[serde(default)]
    pub retired_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b095e1389c62ca077d3be9beb9859431b507ecdf87ad673de499bc6c2902d1d8","st":[72,700,3],"unstructured":"no","semantic_type_hint":"user_identifier"} */ #[serde(default)]
    pub retired_by: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"fb1897de14a655bc327b7d71766579b4c45f6093a0e6678437451e28c990da68","st":[14,800,3],"unstructured":"yes","semantic_type_hint":"description"} */ #[serde(default)]
    pub retire_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntrySummary {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"792fc71b4ff884218c0e0ff74fd11671719669ba781f1bcb333807fc0fae390b","st":[14,900,3],"unstructured":"yes","semantic_type_hint":"description"} */ /// Present only on reusable definitions, never on ordinary gallery canvases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composite_description: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"2338b01aff554808b8d6293c745d869e1f8bc7f358a03c1ac63e22b312039d70","st":[24,750,3],"unstructured":"unresolved","semantic_type_hint":"generic_identifier"} */ pub entry_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"7770793745b8dc7d50bfd687fbd41236c4a0dc34abc7daeecc9ba0cd5d66ff54","st":[66,700,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"5ed8034c9aec269fbb30718493db024280c7185613ff0ca89564b6b243baf7e3","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"89b026340a0adf76e22d15faa32bd93bc20e5ea667d5aaa5969c80985bebafed","st":[26,950,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"9a8af2a583818bb84c820247c4b9214ae01d684a34d6295309af12b4382cff93","st":[68,900,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub promoted_at: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"4a770ead1a9b78745fb062576ca51c089e985ed4f0b4cbb00e053d52a8436cf6","st":[64,960,1],"unstructured":"no","semantic_type_hint":"status"} */ pub status: String,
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"7ec3042d7e77342de6a7e290cdae3a364bfe5f19a5d46eb86b08164ee6a907ef","st":[3,950,3],"unstructured":"no","semantic_type_hint":"collection"} */ /// Newest promotion first.
    pub entries: Vec<CatalogEntrySummary>,
    #[serde(default)]
    pub next_before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"a2a7254c4c392c460e340b4ff6215bb16ae9e7e269256017ac0f34303a825c16","st":[8,900,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Active entries (all entries when retired ones are included).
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
