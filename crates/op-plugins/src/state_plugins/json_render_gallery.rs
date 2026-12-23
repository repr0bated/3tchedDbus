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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1feec50e48624c1dc5da8dc125e87baca8b7dd5015c813c0f79070b1edfc8818","unstructured":"yes"} */ /// A json-render spec: `{root, elements}`.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2629fa050131a83ff9de2512a9e9cf25a66b13a84715e2090a6f984a4de84673","unstructured":"yes"} */ /// Return items older than this ID (the previous page's `next_before`).
    #[serde(default)]
    pub before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"adfff5ceb32d61280351a6874f367cfab4e521ff7cf36e55ae2b53e7602c4847","unstructured":"no"} */ /// Page size; 0 means the default.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fded869a88074c2f72b453b87bcaf46307f8749f257c9573be8a0560fb6e9a37","unstructured":"no"} */ /// Include retired entries.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1c7b2ec23395c7455641c5230cf0299bf4f13dd184bc0008a513813386cb11bd","unstructured":"yes"} */ pub candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_4","chunk_sha256":"375e19f7efd25d1203322ddc04fcb64980b66a5857debb30029d4d59d0fb1d33","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"bb114ab51777caab5fc1ddfcfbe5d6a07a102b4649d184a14b94c32a14628810","unstructured":"yes"} */ pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f46111ed591418be96938a56a4eb8785c324e04ad95618eb15f09407bd04a485","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"643388afde4a27e077bd30c71a8519c4f56377b2c445ee7767b117de346edbb8","unstructured":"yes"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cec252fd80c0ec655b0a2a488304f0bd3d9f3abec08da085f9fb6c0bf362f95","unstructured":"yes"} */ pub spec: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"caf5b5d1a28e96e93bf956d08b6665fe517c537641988538012e1d78f418a616","unstructured":"yes"} */ pub svelte_source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ff7c0b891849e17a5b8c37a8df26a4ec2aebed3af8f2da2a4c7c4c235f63365a","unstructured":"yes"} */ pub compiled_output: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_16","chunk_sha256":"87f1cb943e4777ec3eae8c92177282f88164c7a8ba7b833922ed075bb13efb28","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"3fc383eadce53b96cf53425c0a4ca921831be0bb3957482f6bd08a700a68904e","unstructured":"yes"} */ /// sha256 of the canonical element content.
    pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_dd3833fdbd2e2c9fa867f51e_structured-v3_3","chunk_sha256":"d4886d2f5f473ca95ba5979a340273103882c11af099b3dabbfbaeab716de106","source_sha256":"ce5af374558db3aebcf0e200750b1367d53e3284d4eccddd8005cdf12897b531","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-signing/v1.md","version_id":"ver_dd3833fdbd2e2c9fa867f51e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"a4cf4aaa03b5cd0e5588cc8e2d4e3ca5e15ba01360a04cd697e1342e8a6c2c1b","unstructured":"unresolved"} */ /// sha256 of the canonical json-render spec. Kept so the existing store index still matches the canvas.
    pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"f1cb118a3e301d69dd22957fd1b34b25ce4a90fff0edc97ca4dfba6e4fe050d3","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cozo_relations: Option<std::collections::BTreeMap<String, Vec<Value>>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7ab131f51883ee03ca13e7a14031852edf05a8db48c84865d1623520bb6047f7","unstructured":"yes"} */ /// The chat Canvas profile export the spec was validated against.
    pub profile_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d15065fd3d72852078ad24f60437c396e7cf1fdcb3fe54006de11523843e7c77","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"eefb454890d95a891fc83b0024aaf913013bc0a3f39ab54780ed9dffdab7a9bc","unstructured":"yes"} */ #[serde(default)]
    pub promoted_entry_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CandidateSummary {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"dbc5e34c7987705c6de4ec9082cd794ff198300052063a874610acb9edb8273b","unstructured":"yes"} */ pub candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"025db57a1554ad13fc89acdcff18ed78cbf55d14c7204bcb2d1a644dcd8f0143","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f72699ef0ea6ad712b0f399001c782e91689babc6351eadb9158650f7dee39ef","unstructured":"yes"} */ pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"34e425ff9f6488407a64c7a8755ad175286b1bf63b51044dfaecf07d24186038","unstructured":"yes"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"dae85c9f18e67d957fcc4fed69626cea3f00e5e2a9c40558a5f1a9b530bd963f","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"74b6f6b03c7fffda9d60418cf4d525157bf87d1e096d188d1dda87ac57aab679","unstructured":"yes"} */ #[serde(default)]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"40c28e666cbb9987fa56e30ff11ba88c873c80e4eba31690c97c0a9fbda25ce9","unstructured":"yes"} */ /// Newest first.
    pub candidates: Vec<CandidateSummary>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"7661e91d7b9af3a36e4923d59fe2a1f728c40281448f6cf2d38a30e87f162e74","unstructured":"yes"} */ /// Pass as `before` for the next page; absent on the last page.
    #[serde(default)]
    pub next_before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"97f9f1dba28715e19996157dcb0b805fc428be130d0b7359b2b18054c33d5dda","unstructured":"no"} */ /// All of the caller's candidates.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"33017b92d7057c5357b6e65a28245a31bf7446c7f1d7a2d420e281b5f59eec2f","unstructured":"yes"} */ pub entry_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c654b3146190c0cbcfc35c9332cbbbfbec43ce57e9addbc8e4a4f61907ebe64e","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"fbd336dd35c691ef476c9d3ea628469e0dfcf66550b292a2da376c97a135e7b0","unstructured":"yes"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd5b985f6ce7c5f04a74249cd6fc16af10e14c5d29163a29754eaa92e86c16e4","unstructured":"yes"} */ pub spec: Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"eea40641b0795c38895c2fc3d6b614a3d57c4df2ce4514792973104de20d229a","unstructured":"yes"} */ pub svelte_source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"152332ae63b9abd61d33b09e162ad5c65d1d8a534b2a9d6f045d8cdc3d3ae27c","unstructured":"yes"} */ pub compiled_output: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"02c7659df54aa9db656379de0beaddf8b65321cfa2cb319634d8ee8ffa8a1d76","unstructured":"yes"} */ pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"85b91fa0ecd8bbf247ebdabe34b021ab29fc3d41b4c3c95aeacc0e64bf2b1f45","unstructured":"yes"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"relationship","source_fingerprint":"5256f5eee5616d58addc2b51e1a9aa1a4714c5464086c3e8d4435c0fc6cfa0a4","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cozo_relations: Option<std::collections::BTreeMap<String, Vec<Value>>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f3209711986c5a7c8b14a86d37f5dd2433b76452dc232d4d2f740737940accf7","unstructured":"yes"} */ pub profile_sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b10f62a8f4b466cfa6e6ea34fb9304b89855783a5d26671d10044727c4292f98","unstructured":"yes"} */ pub from_candidate_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"675c9587fe01b4caad1787786421439573fed56da78cf67ed83a908745fd7f09","unstructured":"yes"} */ pub promoted_by: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"16b65f4117ed1fc4e4b7d9527ba446ebf846fb2b4d17758603cacd7d459572cb","unstructured":"yes"} */ pub promoted_at: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_43f10689b5feec4ac12350c9_structured-v3_0","chunk_sha256":"80bee07524c71cac4e21264a32a8aba9ce64aba271b0de17c0d28591eba8d6f1","source_sha256":"46298613cfdfdc10539c046429dda4c11f0f19dfe5dbd365680ecc21cd2734b0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/fuzz/corpus/oscal_load/minimal_catalog.json","version_id":"ver_43f10689b5feec4ac12350c9"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"80026ef4d94ba94d65c256134c0e8d02a3b1aa45d72ba1719b5f1ca7c22117e9","unstructured":"no"} */ /// `active` or `retired`.
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a4fd9892f79b36eb1b283bffc7181c7a5eaa3ad740038d7e2db28c5590c874e0","unstructured":"yes"} */ #[serde(default)]
    pub retired_at: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"9cf095a95374f4cd8e30b67215c576196953985c88472ff967ed1497905202c3","unstructured":"yes"} */ #[serde(default)]
    pub retired_by: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"7864ca8c5b94e0303914b79b110de300df8b95717d562fce0f5ad04b1044b4a6","unstructured":"yes"} */ #[serde(default)]
    pub retire_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntrySummary {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9c0ff451e5f247fa3841bc324cb8d9060a2cc8ae2cfce932dda992ecf973420f","unstructured":"yes"} */ pub entry_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cab27c1eb24e59401c26e3cb9d966933f8b3cb193ca9d9a6672844e7217895e","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"06af037b0a1c968a06b6bc757020034ce7dfb46e79d45a610d24951852e51261","unstructured":"yes"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c7815325606c9b213ea11ecd04595f1fb0285cb2f1de9d82aca1811845846451","unstructured":"yes"} */ pub spec_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4f93434f5bafa0452ded831cb31732c2725ba660c63224c161a3986e51fd38c9","unstructured":"yes"} */ pub promoted_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2cbdb2a543bee968c98c4baf709659a3d434f1409ae663211edec93c02b16322","unstructured":"yes"} */ pub status: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e46bc6b0fb5ac63cd494fbb9fcc004b60ae98fec5f0075737267ff42560336ea","unstructured":"yes"} */ /// Newest promotion first.
    pub entries: Vec<CatalogEntrySummary>,
    #[serde(default)]
    pub next_before: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f3aebf3b7e2848b5f0acc90ae2d8e38fab159b1744d1853b1c8f0392f4a226d4","unstructured":"no"} */ /// Active entries (all entries when retired ones are included).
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
