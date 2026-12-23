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
//! record. Promotion adds compositions of existing Canvas components; a new
//! component type still needs UI code and a profile import.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"code_schema","ip":[160,850],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a7597a2ab2201b5835d381aa6f1c7beb88708543619799bb45c13529b9bda24","unstructured":"yes"} */ /// A json-render spec: `{root, elements}`.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f7f09c1532b4c107a60d61bd550938a6f6449e6589a8fc9b5f556722302758b","unstructured":"yes"} */ /// Return items older than this ID (the previous page's `next_before`).
    #[serde(default)]
    pub before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2bb11cf414ca3609b91a75591e76260e58f166cc342b78f5648e241f111f5b03","unstructured":"no"} */ /// Page size; 0 means the default.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2c80fcfc141c8bb752c79ab2e5d3ff24b5ad2b070fb920ed776920da68aff2b","unstructured":"no"} */ /// Include retired entries.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ff9ee11646c17e2a623b8cc4e2c491ed2ca7dcc7845421f0fd8235df0fd7e88b","unstructured":"yes"} */ pub candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_4","chunk_sha256":"375e19f7efd25d1203322ddc04fcb64980b66a5857debb30029d4d59d0fb1d33","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"identity_access","pii":[1140,530]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"b311fae2b85973af8f4f76ae262ee756298e670e2f4161c67a98d34953e95121","unstructured":"yes"} */ pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[70,940],"pii":[470,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3986c146a4703bbcc70a965f5396bd4b8cdeb3b2079d71ebe24878641e7254bb","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[80,930],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3d22dc451d7e25da2c708e08fd7d3010f43c809c0bcccb2ce03148949c299db8","unstructured":"yes"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"code_schema","ip":[260,750],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbf0cc50ba48aaa2dfb1ba83d40e4f26bafe759a8813571872cf11c1003a2e19","unstructured":"yes"} */ pub spec: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"code_schema","ip":[240,760],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"6133128c01f5a0ef194566cbea7d288bf7b6dfc3960bf26174db80a6d8b71bb5","unstructured":"yes"} */ pub svelte_source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"code_schema","ip":[230,770],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"808c10c7443365e7d50b64c5b80f3c02b1dad1751792d3c5dc249f5262d37617","unstructured":"yes"} */ pub compiled_output: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_16","chunk_sha256":"87f1cb943e4777ec3eae8c92177282f88164c7a8ba7b833922ed075bb13efb28","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":590,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"bb4c5ddaf72b1eca4b2a3cb303506e0f601ade4c06c0fa342ae181e0be56d14b","unstructured":"yes"} */ /// sha256 of the canonical element content.
    pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_dd3833fdbd2e2c9fa867f51e_structured-v3_3","chunk_sha256":"d4886d2f5f473ca95ba5979a340273103882c11af099b3dabbfbaeab716de106","source_sha256":"ce5af374558db3aebcf0e200750b1367d53e3284d4eccddd8005cdf12897b531","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-signing/v1.md","version_id":"ver_dd3833fdbd2e2c9fa867f51e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":470,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"abadb47d4762008261defecbff6f96b5881f5013a34d6c6a8b51f4df97638b82","unstructured":"unresolved"} */ /// sha256 of the canonical json-render spec. Kept so the existing store index still matches the canvas.
    pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[60,940],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"abbfcc2f6fe4f72878714b546becdaca6d0e5ad505ad94c25d2d2e8d266d07a6","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cozo_relations: Option<std::collections::BTreeMap<String, Vec<Value>>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[50,960],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"57a836450f1bd2e006d849ed775880163af099f303fa826851017ef7d49e5bd3","unstructured":"yes"} */ /// The chat Canvas profile export the spec was validated against.
    pub profile_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"structural_metadata","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f42af67fa2f38f35b40512659b7ba563c4deeff6e8063c0b8b6d1d5061a1423e","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5e20b095b76627303403babc0d1de42af78c264906eee176cdcdc169dddcbeb7","unstructured":"yes"} */ #[serde(default)]
    pub promoted_entry_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CandidateSummary {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"53bc5c49850ec03e2a194ec85a88a15fb87d0385c1a7be54a721dbbce3aa765f","unstructured":"yes"} */ pub candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[60,950],"pii":[580,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32ee5991499f6c4a0ee42e65440b93d8f6526cd089e821e9d09c514111ae9c6c","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"4a2b52d8f5efdb9d8f313df12c39181ff267fea05fe53bfc5f0af6e9dda5150a","unstructured":"yes"} */ pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"1e49b3669ff23f9347fca089dcdce5bb0cec72c242558cf65bfd47fe56e6be03","unstructured":"yes"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a7f8d5eb55393d733c9f9ce2c3a6b04fd78bc74fe0a8455bcd5d5aaa9f2f0bdd","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"23e76e000a7527a2360ac1309c21d791eb8412dafab22bcc86df20a5d5e6de73","unstructured":"yes"} */ #[serde(default)]
    pub promoted_entry_id: Option<String>,
}

impl From<&Candidate> for CandidateSummary {
    fn from(candidate: &Candidate) -> Self {
        Self {
            candidate_id: candidate.candidate_id.clone(),
            name: candidate.name.clone(),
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[110,890],"pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"383a494b33e02508b7590b4d52f8b6ce4f09830455a51b871c6efe4842556f9c","unstructured":"yes"} */ /// Newest first.
    pub candidates: Vec<CandidateSummary>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"structural_metadata","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"9476921d1f491353d5d107c37f5a0e903f8e0042ed9140f09687920af5b2e84e","unstructured":"yes"} */ /// Pass as `before` for the next page; absent on the last page.
    #[serde(default)]
    pub next_before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"87ed11351c6564fdd63370d782b83cfb7f2443bb0e0367c807b274aac17663b2","unstructured":"no"} */ /// All of the caller's candidates.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d584dc4fc3f6aa49250bf418550b494296b6c303e160799ed3f1f5696769e90d","unstructured":"yes"} */ pub entry_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[50,960],"pii":[310,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72b494576b60d8c3a2e6cf4725c062511842a9774ee8f6937213d1af1e4bb61c","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[90,920],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3350db10543089fe66fdedb5e73bf8ebe7701a0c8fa74b8e9919398e99d57074","unstructured":"yes"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[150,850],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2f09f2d08645eb8282a9668acad0040e75a51d9106c4e0b0781db7b42465c58","unstructured":"yes"} */ pub spec: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"code_schema","ip":[290,700],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"59d124b7db70f21c0d97777e57a11c10ff1f8847bfab3f156dcb6bf86fd721b3","unstructured":"yes"} */ pub svelte_source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"code_schema","ip":[190,810],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"18ac7869866b9671c94073a18fbcd2d09617b3d69a030f6b779ebe89583a30e4","unstructured":"yes"} */ pub compiled_output: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[30,980],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"d7b910c7f72e4c354800e9cd903112fa311d5283cfba150cb4aea12343b85c3e","unstructured":"yes"} */ pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[30,980],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"15ad7f12299cf054b8cc1744180e19955a8e5bb382b39e81e66f3a5826c9d596","unstructured":"yes"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[40,960],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"0271853cfad0847e598ef89005d94432ca006d32f73bbef3c27c49f1e4640dd8","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cozo_relations: Option<std::collections::BTreeMap<String, Vec<Value>>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c7ded8a6a3d4142e50a8a7b67ad5fc1d5380f76aaf055e4a416a83a5e012aeff","unstructured":"yes"} */ pub profile_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"211d1581ad41f1436acbb87873640e9861697ced726a33cab844f5d23228c85a","unstructured":"yes"} */ pub from_candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"compliance_audit","ip":[30,980],"pii":[1170,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"5a58db469a619e8cc1967a15c5b9e3885efd63bd3ce648e95c67d0ef5664813d","unstructured":"yes"} */ pub promoted_by: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"dcc0f38bf1ef043cb683d1b083dd9b8d206e4d39877bd65c0e724a7af5b0aab6","unstructured":"yes"} */ pub promoted_at: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_43f10689b5feec4ac12350c9_structured-v3_0","chunk_sha256":"80bee07524c71cac4e21264a32a8aba9ce64aba271b0de17c0d28591eba8d6f1","source_sha256":"46298613cfdfdc10539c046429dda4c11f0f19dfe5dbd365680ecc21cd2734b0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/fuzz/corpus/oscal_load/minimal_catalog.json","version_id":"ver_43f10689b5feec4ac12350c9"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":410,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"7184fcb2775dea8b99b5c2f452cae95dd477fc02de98d595db3712915a8ee9be","unstructured":"no"} */ /// `active` or `retired`.
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"fbcb36a5256eee248765b3f654fecbe89c59fbe8d1f31707dc34ce2ad6969143","unstructured":"yes"} */ #[serde(default)]
    pub retired_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[20,990],"pii":[490,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"02a27e8f7a6229462d8c9c6d39d7533d0dc83e5c45a5536b93f9206155b8dde0","unstructured":"yes"} */ #[serde(default)]
    pub retired_by: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[50,950],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c3fbd8931e3d0e5df6851402fabea2088ed7c47fd840153b64d672e496136f21","unstructured":"yes"} */ #[serde(default)]
    pub retire_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntrySummary {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"28d67ffaeb7b3fdcf7a8c61910d0e8a6189b393bdf21d56a3c80361b6c910ff5","unstructured":"yes"} */ pub entry_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[70,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c076e5cb1905c6de47f345324f2b9e51f4db495ec7e1128fbe8a2d9e04af598","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[100,910],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"e163e3141cd2979f5d57adf802aeb0bc79879c04cc4adb2df54ba3b17d2421d0","unstructured":"yes"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[60,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"99666c792eeb472292da701e9c81789b2e2cc53268b3b08d39d81a46b315cc81","unstructured":"yes"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"3d0945b672ae0d6c4d294b62d1f320c6c25810c259c00cf1079f5145ef08623a","unstructured":"yes"} */ pub promoted_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"44de9f2aa94607b875e36f9132efa59a083d511fc89c0ff83da590f1e0520619","unstructured":"yes"} */ pub status: String,
}

impl From<&CatalogEntry> for CatalogEntrySummary {
    fn from(entry: &CatalogEntry) -> Self {
        Self {
            entry_id: entry.entry_id.clone(),
            name: entry.name.clone(),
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[220,800],"pii":[160,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a789492791de345d42bc06ecbf8f851d1bb7e89d0d88e807a1367036856f7bb","unstructured":"yes"} */ /// Newest promotion first.
    pub entries: Vec<CatalogEntrySummary>,
    #[serde(default)]
    pub next_before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f028e224cfe46c5db41f33dd9218ee84d17e55b0099ac643ff5e7b641a48267b","unstructured":"no"} */ /// Active entries (all entries when retired ones are included).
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

fn validate_element_source(what: &str, value: &str) -> Result<()> {
    text(what, value, 1, 1_048_576, true)
}

/// Structural checks of a stored candidate; the canvas itself is checked
/// against the sealed profile by the caller.
pub fn validate_candidate(candidate: &Candidate) -> Result<()> {
    validate_uuid_v7("candidate_id", &candidate.candidate_id)?;
    ensure!(
        !candidate.principal_id.is_empty() && candidate.principal_id.len() <= 512,
        "invalid candidate principal"
    );
    validate_name(&candidate.name)?;
    validate_description(&candidate.description)?;
    validate_element_source("svelte source", &candidate.svelte_source)?;
    validate_element_source("compiled output", &candidate.compiled_output)?;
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
    validate_name(&entry.name)?;
    validate_description(&entry.description)?;
    validate_element_source("svelte source", &entry.svelte_source)?;
    validate_element_source("compiled output", &entry.compiled_output)?;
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
