//! `snowball` StatePlugin — exposes the live streaming-snowball audit chain
//! (`op-snowball`) through the `org.opdbus.v1.plugins` surface, reachable over
//! `PluginService.CallMethod`.
//!
//! This is the correct home for the capability the Lovable frontend mistakenly
//! called as a standalone `operation.snowball.v1.SnowballService` gRPC
//! package — there is no such proto and there must not be one. New backend
//! capabilities register here as plugins; the served gRPC surface stays the one
//! shared route-builder.
//!
//! The ledger has no snapshots (owner, 2026-12-14): snapshot, rollback,
//! retention, DR current-state, stats and projector-stats methods are retired.
//! The legacy `StatePlugin` view reports whether the chain exists, and refuses
//! writes so it cannot create a competing writer lifecycle.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::path::PathBuf;

/// Default on-disk location of the streaming snowball when
/// `$OPDBUS_SNOWBALL_PATH` is unset.
const DEFAULT_BASE_PATH: &str = "/var/lib/opdbus/snowball";

// ── Audit-trail query surface (accountability-audit-trail spec) ──────────────
//
// These types are declared at module scope (not inside `snowball_schema()`
// like the older output structs) because `op-grpc-bridge`'s MutationEngine
// imports them to implement the `query_events` / `verify_chain` dispatch arm.
// The same `EventChain` that the gRPC `EventChainService` serves is read here,
// so the D-Bus/MCP path and the gRPC path never disagree.

/// Input for `query_events` — paginated audit-trail query.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, Default)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.query-events-input@v1"))]
pub struct QueryEventsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"522d65ec9f02012c0d32da62c24860a0885e75ce5ced45b2c2c70bf7ed40adf4","unstructured":"yes"} */ /// Filter by plugin_id. Absent or empty means all plugins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebc7f65586a574c9e01720e0de89b8ea1bc29a829332910be1ab62ec97b51299","unstructured":"no"} */ /// Return events with `event_id >= from_event_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_event_id: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b94593b8220e6ac557d0c9ce4a4a5e6966fb1a42f30e2cbe81bdec1d1aad79d8","unstructured":"no"} */ /// Return events with `event_id <= to_event_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_event_id: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dfb295bbc5681527ab84c9bc6f96534db95856ac5613a6bd2caea7fe4cd78d31","unstructured":"no"} */ /// Max events to return. Default 50, clamped to 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f41a48d9916ddb7a95067daa6ee7e9a9868ed4f99c3f9cab5e6abaa7d54e27e7","unstructured":"unresolved"} */ /// Filter by decision: `allow`, `deny`, or absent for all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
}

/// One audit event, flattened for transport across the plugin surface.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.audit-event-record@v1"))]
pub struct AuditEventRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cd43b4efe6628fd036122aba106fce2091f05676d7444d4fc3f319403ab64818","unstructured":"unresolved"} */ pub event_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"e99d6496927654acc32bd611d3e8fc2253791a4a152c5b4e5cdc4768d84788a4","unstructured":"yes"} */ pub event_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"eb99d7de822aeb8edbcf74668f3e4492af185473dd50a3f95899e39cb886e151","unstructured":"yes"} */ pub prev_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_920","chunk_sha256":"b8b21b95b88319948d76d2cd9f9e4053d2e75445cecda2cc35585953dd4512f7","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"42cb8009eff87576433e72e74919a6c9c4dbb5b692973025a312a36ef09b318a","unstructured":"unresolved"} */ /// ISO 8601 / RFC 3339 timestamp.
    pub timestamp: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"2a32387daf1ccc12a0d3b1944403ac76eeb3193670086f88db6559be9a630c1a","unstructured":"yes"} */ pub actor_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"714bf1628a64cd94e7489d8e075c2a756b4148bfa57d7dc91a7d0e884910cb30","unstructured":"yes"} */ pub capability_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d8b157ed3946a5f66e2aef8bb681df1e3da3242710808c4895f0eca04f0f096","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"eec3f1245fee59aab145004673fb7934797aa4bb730c717c0b7fd1684a75213c","unstructured":"yes"} */ pub method_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"12f3529c5437552cc6ca3e95a16f3d22acde7366914f6386d931bec91d0c707e","unstructured":"yes"} */ pub operation_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"544b2ee7f45b9902735b1403ab7a45ddd0aafdab5af4033405979859c00916a0","unstructured":"yes"} */ pub target: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1d6866b1c890a8d9929537ac2ab96cc404113e847b81f456b8eafb3df1c7802","unstructured":"yes"} */ pub tags_touched: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9ec946295e972d875fafc8f45327d56a3ec73b105541bdf323f538ec8fb23466","unstructured":"yes"} */ pub decision: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"5c9f82aec160916b8ef81e1dc4ab631c006b3730e0396c6f4c533a5aecc9dac1","unstructured":"yes"} */ pub input_patch_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"89944d33d192df9d2f002518dbf40eeaab0dbc72368063fa69a448032e712f07","unstructured":"yes"} */ pub result_effective_hash: String,
}

/// Output for `query_events`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.query-events-output@v1"))]
pub struct QueryEventsOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_465","chunk_sha256":"a15ba5a1f561b94fe05e3adcc71852d82e3101010aada071c6eadbd6f2585a4b","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"e0c9c6e91a8ed2ffb5cabd7711b35d6ad1a41aaa9e8c7e725086892a0cb11d32","unstructured":"yes"} */ /// The page of events, oldest-first within the requested range.
    pub events: Vec<AuditEventRecord>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdfbfb4c37f96b640087f03bbd286cd5539c9985d1e5f7af100c6759817d6daf","unstructured":"no"} */ /// True when more events match the filter beyond this page.
    pub has_more: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d2b14ed506995e28b73ac03bc47d9c071d4b1a6b67c273344a4974805b2c08d1","unstructured":"no"} */ /// Total number of events currently in the chain.
    pub total_in_chain: u64,
}

/// Semantic retrieval restricted to the authenticated caller's current session.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.search-own-events-input@v1"))]
pub struct SearchOwnEventsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"8e904783d0ce6e6db0d0e23fc2e17e82a364f9ab4ea0204818c6740f26da47c7","unstructured":"yes"} */ /// Natural-language question, bounded to 4000 UTF-8 bytes.
    pub query: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0e842e53680075226cd1e60a16eda9a1ab0254d0199bbc6ab544a41ca2081a8","unstructured":"no"} */ /// Maximum results, between 1 and 20; defaults to 10.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.evidence-match@v1"))]
pub struct EvidenceMatch {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2e0ae2480669b64747219cb5e0a2f24c847795cf2bfad273db53405da6cb434c","unstructured":"no"} */ /// Similarity is a retrieval ranking, not proof of an explanation.
    pub score: f32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1992f8b8bf920b1067c4dbfa04c57337b4f16156b71a4be5718c8397addb695e","unstructured":"yes"} */ /// Metadata resolved from the authoritative chain, never the vector payload.
    pub event: AuditEventRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.search-own-events-output@v1"))]
pub struct SearchOwnEventsOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f457ce69a059ba82045adbedfd3b17213730e580fd5a4a8a191b5f93650bc5c","unstructured":"yes"} */ /// Actual Voyage embedding model used for this query.
    pub embedding_model: String,
    pub matches: Vec<EvidenceMatch>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f4974b97f0eacb422feb87ef5cad5c5235c17bcb460145b0eea8bffd4c9ecdc0","unstructured":"no"} */ /// Index hits rejected because canonical session/event provenance did not match.
    pub rejected_hits: u32,
}

pub const SEARCH_OWN_EVENTS_CAPABILITY: &str = "cap.obs.snowball.events.self.search@v1";

/// Input for `verify_chain` — hash-chain integrity check.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, Default)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.verify-chain-input@v1"))]
pub struct VerifyChainInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"495ea2b1c4586eaa17dda506d90cc8fc2c1f9d32c16059d4b1d2e24804da5b5c","unstructured":"no"} */ /// Verify from this event_id. Absent or 0 means from genesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_event_id: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b816073e1dfcddd3646308d89909f436fa120c70c460a8eea0521b95dfc57663","unstructured":"no"} */ /// Verify to this event_id. Absent or 0 means to the latest event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_event_id: Option<u64>,
}

/// Output for `verify_chain`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.verify-chain-output@v1"))]
pub struct VerifyChainOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"694ca3b1789876d94b437ce99e09b198d4206bad6a11e54da848b8d9d1a21ea4","unstructured":"no"} */ /// True when every event in range hashes correctly and links to its predecessor.
    pub valid: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5eaae028b772c81916c67a52d0a8e0b50466fc23d7737c65a3787de1ab251b44","unstructured":"no"} */ /// Number of events checked.
    pub events_verified: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c99d9aebe789ad202dfc8dfa24125c4508d66d9ec72e80de0e4c9d857bf9795a","unstructured":"yes"} */ /// One entry per detected integrity violation. Empty when `valid` is true.
    pub errors: Vec<String>,
}

// ── Seals: agents' final reports and tool calls on the ledger ───────────────
//
// An agent seals its final report, and each tool call it made, as one
// completed `snowball.seal_report` / `snowball.seal_tool_call` call. The call
// commits through the same MutationEngine path as every other method, so the
// seal is the state publication of a hash-chained ledger event bound to the
// calling identity. `list_seals` reads them back from the chain; there is no
// second store and no HANDOFF file.

pub const SEAL_CAPABILITY: &str = "snowball.seal";
pub const SEAL_TEXT_LIMIT: usize = 16 * 1024;
pub const SEAL_FIELD_LIMIT: usize = 512;

/// Input for `seal_report` — one agent's final report for one run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal-report@v1"))]
pub struct SealReport {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6dcea133b39cb41c77566f8fb25ec3610afeefb25bc8a8a17845793eafa769f2","unstructured":"yes"} */ /// The agent run this report closes; tool calls carry the same id.
    pub run_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"333a8071044ccbaa78282152a42afbf3c07ee584cb0d91defe135f42bc369c6c","unstructured":"yes"} */ /// Agent and model that did the work.
    pub agent: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6ccf4f682ec6a730934bfc9734ff8ca07b8fc5aea9ec06076a03bf76666aa02","unstructured":"yes"} */ /// The task, in the owner's words.
    pub task: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a7ad2e2e5bffa3614c8c539b7a649b23ef0d6cbaa56d2b616f3049657f2d651","unstructured":"yes"} */ /// done, blocked or partial.
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2037","chunk_sha256":"a15ba5a1f561b94fe05e3adcc71852d82e3101010aada071c6eadbd6f2585a4b","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"4c522912193295fbe3e7e377a626c28f72101041ca1123fa294f720bdd8e5828","unstructured":"yes"} */ /// What came of the work: results, decisions, risks.
    pub summary: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c015da877d655a353e08e99980c06e3dccf0d0218a5438c09cb7563599c0c6b5","unstructured":"yes"} */ /// Commits made, `<repo>@<sha> subject`.
    #[serde(default)]
    pub commits: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11d56e7328f96b71fcdded864106a8e1c6dd93ea4f4c769d56415a18b4c4ce54","unstructured":"yes"} */ /// What is left for the next agent, if anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// Input for `seal_tool_call` — one tool call an agent made during a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal-tool-call@v1"))]
pub struct SealToolCall {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e4572c20d772246a763b284581a5d0b85aba74c5f413f1164ea53ca9c4095df","unstructured":"yes"} */ /// The agent run this call belongs to; ties it to that run's report.
    pub run_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"71c885f9b4bfc2590e251265c8b32eacd9616c177aaddcbf8c5c26ccecde9b5e","unstructured":"yes"} */ /// Agent and model that made the call.
    pub agent: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"13988cf0881fdd9762dee478fb9cc96afc52e9eae5751a6401d8b9b3a750d36c","unstructured":"yes"} */ /// Tool name, e.g. `bash`, `edit`, `snowball.query_events`.
    pub tool: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f26eb4e2ed76bd1837ed46cc882f45b4258419ebcbe3aece0d81b866b271a3b3","unstructured":"yes"} */ /// What was asked of the tool (command, path, arguments), no secrets.
    pub input: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_909","chunk_sha256":"965af178a63e92d86f0da1b6cc13fa1fb9262ac218ab219c9c597bf2c5bac202","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"55894f6cb10e3af01d30bb344cd9928c21d4d447ef148ca97a06b583e0d024ab","unstructured":"yes"} */ /// What the tool returned or did, in brief.
    pub outcome: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"abc2e7be44cae22814a44fdffbb31be0feeeb1b83ed61383e9046161ea210da5","unstructured":"no"} */ /// False when the call failed.
    pub ok: bool,
}

/// One sealed entry as published on the ledger.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal@v1"))]
pub enum Seal {
    Report(SealReport),
    ToolCall(SealToolCall),
}

impl Seal {
    pub fn run_id(&self) -> &str {
        match self {
            Self::Report(report) => &report.run_id,
            Self::ToolCall(call) => &call.run_id,
        }
    }
}

/// Output for `seal_report` / `seal_tool_call`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal-receipt@v1"))]
pub struct SealReceipt {
    pub run_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"915664284dd66efc27be271bf07a08d8af524db7c156df8d89e7ddaff4cf1ea9","unstructured":"no"} */ /// `report` or `tool_call`.
    pub kind: String,
}

pub const SEAL_COMMENT_LIMIT: usize = 4 * 1024;

/// Input for `comment_seal` — a note on one sealed entry, by its event hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.comment-seal@v1"))]
pub struct CommentSealInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"395710ddc83076338878de810fa57505f8ab9f87401b04ae570092081772c02d","unstructured":"yes"} */ /// `event_hash` of the sealed entry, as `list_seals` shows it.
    pub event_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ca249302a1cca7e13b084eeb323168351517ac65f8eafa150290df717399e051","unstructured":"yes"} */ /// The comment, 1..=4096 bytes.
    pub text: String,
}

/// A comment on a sealed entry. NOT authoritative: it is linked to the seal
/// but kept outside the ledger, unsigned, and never changes the sealed record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "obs.service.snowball.seal-comment@v1"))]
pub struct SealComment {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e062cef283d867031fc21330ff19ecff11744aa6362a287c7999152cbe3d2bb8","unstructured":"yes"} */ /// The commenting call's ledger operation id.
    pub comment_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"325a0c908cde9376e793665bae91a1666ba406f357d26460b2738200c7438857","unstructured":"yes"} */ /// The principal that wrote it.
    pub author: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0533b8cbd2fc4bf6f95976f4097072b082ef3521278c3c27e7e4c4df54cda3a9","unstructured":"unresolved"} */ /// RFC 3339.
    pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3584ab577e222e53572f0b0552ccf7242e4f0fbe6d626b2e55a5a4f034c3c223","unstructured":"yes"} */ pub text: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd72c6ffcdc9f6bd85509324f73ccae8868865ad4b9323eb2c9c185a9dad43d5","unstructured":"no"} */ /// Always false. A comment is commentary on the record, not the record.
    pub authoritative: bool,
}

/// Input for `list_seals`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, Default)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.list-seals-input@v1"))]
pub struct ListSealsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c7ad3c77b09f169542e4cff5c8db5ccb638b57864fbeb12a0c478d1611dfb8a","unstructured":"yes"} */ /// Only this run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12b25aa93a9c52ccf1f744625f85815836442fa0838b0b56f630e7a6f271edbb","unstructured":"no"} */ /// Most recent runs to return. Default 50, clamped to 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// A seal's signature by the sealing identity's perspective key: the
/// Decoy-signed binding (PKB1, standard base64) that ties the perspective key to
/// the identity's WireGuard key, the ledger operation it was signed for, and
/// the Ed25519 signature (standard base64) over the seal and that operation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.seal-signature@v1"))]
pub struct SealSignature {
    pub binding: String,
    pub operation_id: String,
    pub signature: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66bf25d8de88fcc4eef8ae625f1d6ba22b1be4f3c7ed179689098b843a394783","unstructured":"yes"} */ /// Set when the caller has no WireGuard identity of its own: the
    /// control plane (Malkovich) signed for this principal, over the principal
    /// and the seal together. The seal's `agent` still names who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<String>,
}

/// Whether a listed seal is signed, and whether its signature verifies.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
#[schemars(extend("x-oscal-subid" = "obs.service.snowball.seal-signature-status@v1"))]
pub enum SignatureStatus {
    /// Sealed before the identity had a perspective key.
    Unsigned,
    /// Signed by the perspective key the Decoy bound to the sealing identity.
    Verified { perspective_pubkey: String },
    /// The caller has no WireGuard identity, so the control plane (Malkovich)
    /// signed it with its own Decoy-bound perspective key, for that caller.
    ControlPlane { perspective_pubkey: String, on_behalf_of: String },
    /// Signed, but the signature, its binding or its identity does not check.
    Invalid { reason: String },
}

/// One seal with the ledger event it is bound to.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.sealed-entry@v1"))]
pub struct SealedEntry {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_1","chunk_sha256":"e1e3084e997b947ce975479c0c79c9c649f51a804a4b1fc198c5c1c79fcb183b","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"c7476e84ba54b98b2515c679f50702970e8c4462284f5ad879f01739728c7000","unstructured":"no"} */ pub event_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"75ced6a9983a94f7d778c6c1a3459af4e3cf1b12220c666be6aa105476812673","unstructured":"yes"} */ pub event_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"61ea2bac5c1732d6558290e0013b15dd2f755d7a63464a13b1ff7c71f21cf26a","unstructured":"yes"} */ pub prev_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_8","chunk_sha256":"747467d7788db1e9eb15cc6f754f765c12cbd28f0dc2a032b11e71cbb53a0153","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"dac4cd33f8e52c9e64816eab6a71da2d3a624dd4252a96ec10ce2f00a88a8f7a","unstructured":"unresolved"} */ /// RFC 3339.
    pub timestamp: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"9bfeec83e521338213a787817823dfef550692d1a9325cfb7f0d7b4a257f4ea2","unstructured":"yes"} */ /// The identity that sealed it.
    pub actor_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4783603681d0e36a99728085ff11a78011b3d3697518c43e207b98b144126d4a","unstructured":"yes"} */ pub operation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b43cda5eb4805ee9c620f4e7d966ad83a1478be6ec1d5c7ccf12328575c54d64","unstructured":"unresolved"} */ pub seal: Seal,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_936b37bf7b49e9194d6762b0_structured-v3_7","chunk_sha256":"77527d8d019025ef72a598d61b1e74ab21ff52cba7f8558c1244374fb1415bfe","source_sha256":"6f625a5a593220be8698419e7e286ed92e6c70a0e996fb23cfb6103965cafb43","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/contributing/maintenance_releases.md","version_id":"ver_936b37bf7b49e9194d6762b0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f2d7c26622fdcb8c851148166f0736197604f250a9e15f0769bf1dca14e83873","unstructured":"unresolved"} */ pub signature: SignatureStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f301c0c7415e6fbbdbb82ae19ad33d6b48b346cf68a0fa579ae490e1e5731440","unstructured":"yes"} */ /// Non-authoritative comments linked to this entry, oldest first.
    #[serde(default)]
    pub comments: Vec<SealComment>,
}

/// One agent run: its report (once sealed) and its tool calls, oldest first.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.sealed-run@v1"))]
pub struct SealedRun {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7e14a9821de25af16b1c089eb5d518a11ca3ceb30f76cfd5fbdf2cffaab5ab71","unstructured":"yes"} */ pub run_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f47d4b5d2051f88d7043093f603fb599d64c3455425bdbd468858f90be12ea50","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<SealedEntry>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"92f30b2c6dfb29602e29bf43d99e3598e909260e65ee4b4231495bcbbc87875a","unstructured":"yes"} */ pub tool_calls: Vec<SealedEntry>,
}

/// Output for `list_seals`, newest run first.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.snowball.list-seals-output@v1"))]
pub struct ListSealsOutput {
    pub runs: Vec<SealedRun>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f30a1e104653d46d66ee2a1f0e54c4f88ad27bb98fb42ce919a5d5816fd7100","unstructured":"no"} */ /// True when older runs exist beyond `limit`.
    pub has_more: bool,
}

/// Snowball plugin state schema.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.snowball.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct SnowballState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"33679a66a65b538e515997fa3fe65af41471f3e59daafe1689a2ae076b0feb8a","unstructured":"unresolved"} */ /// `active` once the chain exists on disk, `uninitialized` before first write.
    #[schemars(extend("x-oscal-subid" = "obs.software.snowball.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a506d88d1783f0e2fe621697a893a6614a3b1f13461dab6b8789c234c4890d8d","unstructured":"yes"} */ /// Snowball base path.
    #[schemars(extend("x-oscal-subid" = "exp.software.snowball.base-path@v1"))]
    pub base_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2b363dcae7b30547380b719a5987e2dd64a441c460b7ec0d477609241f5cbda","unstructured":"yes"} */ /// The seal this caller's last `seal_report` / `seal_tool_call` put on the
    /// ledger. Every seal stays on the chain; `list_seals` reads them all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.software.snowball.seal@v1"))]
    pub seal: Option<Seal>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45dd0d3054f2d37f02d96b36_structured-v3_1","chunk_sha256":"f7f033ba25841b36f1ae2174020ae0819980dfad4ef71683cce9ea633d6a22f0","source_sha256":"f497baad251d5b629c5153960ab53c92b796859bd0ab142264177109ceaf6a3e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-package/v1.md","version_id":"ver_45dd0d3054f2d37f02d96b36"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"62eb7217ed17cadcdb47b3c25bb36efdb1a92112e38c5bff86846f87116196e2","unstructured":"yes"} */ /// The perspective-key signature of `seal`, when the identity has a key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.software.snowball.seal-signature@v1"))]
    pub seal_signature: Option<SealSignature>,
}

pub struct SnowballPlugin {
    base_path: PathBuf,
}

impl Default for SnowballPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl SnowballPlugin {
    pub fn new() -> Self {
        let base_path = std::env::var("OPDBUS_SNOWBALL_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(DEFAULT_BASE_PATH));
        Self { base_path }
    }

    /// Report whether the chain exists on disk. Reading never creates it.
    pub async fn read_live(&self) -> Result<SnowballState> {
        let status = if tokio::fs::try_exists(&self.base_path).await? {
            "active"
        } else {
            "uninitialized"
        };
        Ok(SnowballState {
            status: status.to_string(),
            base_path: self.base_path.display().to_string(),
            seal: None,
            seal_signature: None,
        })
    }
}

#[async_trait]
impl StatePlugin for SnowballPlugin {
    fn name(&self) -> &str {
        "snowball"
    }

    fn version(&self) -> &str {
        "3.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(snowball_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cap.obs.snowball.events.self.search@v1" | "snowball.read"
            )
        }))
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        // The only writable projection of an append-only audit chain is its DR
        // `current_state` blob. Emit a real Modify when the desired state
        // differs, otherwise a NoOp.
        let actions = if current == desired {
            vec![StateAction::NoOp {
                resource: "current_state".to_string(),
            }]
        } else {
            vec![StateAction::Modify {
                resource: "current_state".to_string(),
                changes: desired.clone(),
            }]
        };
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let _ = diff;
        anyhow::bail!(
            "Snowball state mutation requires the canonical shared Snowball method adapter"
        )
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let current = simd_json::serde::to_owned_value(self.read_live().await?)?;
        Ok(&current == desired)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("Snowball checkpoints require the canonical shared Snowball method adapter")
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        let _ = checkpoint;
        anyhow::bail!("Snowball rollback requires the canonical shared Snowball method adapter")
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

pub(crate) fn snowball_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(SnowballState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "snowball",
        "3.0.0",
        "Streaming snowball audit chain — event query, chain verification, own-session search and agent seals",
        &root,
    );

    // Add methods
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    // Audit-trail query surface, read from the same EventChain the gRPC
    // EventChainService serves.
    schema.methods.insert(
        "query_events".to_string(),
        method_decl_from_schemars_with_output::<QueryEventsInput, QueryEventsOutput>(
            "query_events",
            SideEffect::Read,
            true,
            "snowball.read",
            "obs.service.snowball.events.query@v1",
        ),
    );
    schema.methods.insert(
        "verify_chain".to_string(),
        method_decl_from_schemars_with_output::<VerifyChainInput, VerifyChainOutput>(
            "verify_chain",
            SideEffect::Read,
            true,
            "snowball.read",
            "obs.service.snowball.chain.verify@v1",
        ),
    );
    schema.methods.insert(
        "search_own_events".to_string(),
        method_decl_from_schemars_with_output::<SearchOwnEventsInput, SearchOwnEventsOutput>(
            "search_own_events",
            SideEffect::Read,
            true,
            SEARCH_OWN_EVENTS_CAPABILITY,
            "obs.service.snowball.events.self.search@v1",
        ),
    );
    schema.methods.insert(
        "seal_report".to_string(),
        method_decl_from_schemars_with_output::<SealReport, SealReceipt>(
            "seal_report",
            SideEffect::Mutation,
            false,
            SEAL_CAPABILITY,
            "mut.service.snowball.seal.report@v1",
        ),
    );
    schema.methods.insert(
        "seal_tool_call".to_string(),
        method_decl_from_schemars_with_output::<SealToolCall, SealReceipt>(
            "seal_tool_call",
            SideEffect::Mutation,
            false,
            SEAL_CAPABILITY,
            "mut.service.snowball.seal.tool-call@v1",
        ),
    );
    schema.methods.insert(
        "comment_seal".to_string(),
        method_decl_from_schemars_with_output::<CommentSealInput, SealComment>(
            "comment_seal",
            SideEffect::Mutation,
            false,
            SEAL_CAPABILITY,
            "mut.service.snowball.seal.comment@v1",
        ),
    );
    schema.methods.insert(
        "list_seals".to_string(),
        method_decl_from_schemars_with_output::<ListSealsInput, ListSealsOutput>(
            "list_seals",
            SideEffect::Read,
            true,
            "snowball.read",
            "obs.service.snowball.seals.list@v1",
        ),
    );
    schema.capabilities.insert(
        SEAL_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: SEAL_CAPABILITY.to_string(),
            description: "Grants: seal_report, seal_tool_call, comment_seal. Puts the caller's own agent report or tool call on the ledger as a sealed entry bound to the caller's identity, and adds non-authoritative comments to sealed entries.".to_string(),
        },
    );
    schema.capabilities.insert(
        SEARCH_OWN_EVENTS_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: SEARCH_OWN_EVENTS_CAPABILITY.to_string(),
            description: "Search canonical audit metadata for the caller's own current session in Accountability mode using Voyage. Does not grant access to other actors or sessions.".to_string(),
        },
    );
    schema.capabilities.insert(
        "snowball.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "snowball.read".to_string(),
            description: "Grants: query_events, verify_chain, list_seals.".to_string(),
        },
    );
    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("snowball", |_ctx| std::sync::Arc::new(SnowballPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Seal {
        Seal::Report(SealReport {
            run_id: "run-1".into(),
            agent: "agent".into(),
            task: "task".into(),
            status: "done".into(),
            summary: "summary".into(),
            commits: vec!["abc".into()],
            next: Some("next".into()),
        })
    }

    fn validator(schema: serde_json::Value) -> jsonschema::Validator {
        jsonschema::Validator::new(&schema).expect("schema compiles")
    }

    fn assert_valid(validator: &jsonschema::Validator, value: &serde_json::Value) {
        let errors: Vec<String> = validator
            .iter_errors(value)
            .map(|error| format!("{} at {}", error, error.instance_path))
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }

    #[test]
    fn published_state_conforms_to_the_state_schema() {
        let state = SnowballState {
            status: "active".into(),
            base_path: "/var/lib/op-dbus/snowball".into(),
            seal: Some(report()),
            seal_signature: None,
        };
        let schema = serde_json::to_value(schemars::schema_for!(SnowballState)).unwrap();
        assert_valid(&validator(schema), &serde_json::to_value(state).unwrap());
    }

    #[test]
    fn list_seals_output_conforms_to_its_declared_contract() {
        let entry = SealedEntry {
            event_id: 1,
            event_hash: "h".into(),
            prev_hash: "p".into(),
            timestamp: "2026-12-23T00:00:00Z".into(),
            actor_id: "a".into(),
            operation_id: "o".into(),
            seal: report(),
            signature: SignatureStatus::Unsigned,
            comments: vec![],
        };
        let mut on_behalf = entry.clone();
        on_behalf.signature = SignatureStatus::ControlPlane {
            perspective_pubkey: "k".into(),
            on_behalf_of: "a".into(),
        };
        let output = ListSealsOutput {
            runs: vec![SealedRun {
                run_id: "run-1".into(),
                report: Some(entry),
                tool_calls: vec![on_behalf],
            }],
            has_more: false,
        };
        let schema = snowball_schema();
        let returns = schema.methods["list_seals"].returns.as_ref().expect("contract");
        assert_valid(
            &validator(serde_json::to_value(returns).unwrap()),
            &serde_json::to_value(output).unwrap(),
        );
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "snowball",
        contract_sha256: "b1fe9bf067316efcbb93c98293d29dc54106dfe2b3a8bac7002f94a59c5996e5",
        annotations_json: r####"{
"group#522d65ec9f02012c0d32da62c24860a0885e75ce5ced45b2c2c70bf7ed40adf4":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"522d65ec9f02012c0d32da62c24860a0885e75ce5ced45b2c2c70bf7ed40adf4","unstructured":"yes","targets":["method_input:query_events#/methods/query_events/args/properties/plugin_id"]},
"group#ebc7f65586a574c9e01720e0de89b8ea1bc29a829332910be1ab62ec97b51299":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebc7f65586a574c9e01720e0de89b8ea1bc29a829332910be1ab62ec97b51299","unstructured":"no","targets":["method_input:query_events#/methods/query_events/args/properties/from_event_id"]},
"group#b94593b8220e6ac557d0c9ce4a4a5e6966fb1a42f30e2cbe81bdec1d1aad79d8":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b94593b8220e6ac557d0c9ce4a4a5e6966fb1a42f30e2cbe81bdec1d1aad79d8","unstructured":"no","targets":["method_input:query_events#/methods/query_events/args/properties/to_event_id"]},
"group#dfb295bbc5681527ab84c9bc6f96534db95856ac5613a6bd2caea7fe4cd78d31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dfb295bbc5681527ab84c9bc6f96534db95856ac5613a6bd2caea7fe4cd78d31","unstructured":"no","targets":["method_input:query_events#/methods/query_events/args/properties/limit"]},
"group#f41a48d9916ddb7a95067daa6ee7e9a9868ed4f99c3f9cab5e6abaa7d54e27e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f41a48d9916ddb7a95067daa6ee7e9a9868ed4f99c3f9cab5e6abaa7d54e27e7","unstructured":"unresolved","targets":["method_input:query_events#/methods/query_events/args/properties/decision"]},
"group#cd43b4efe6628fd036122aba106fce2091f05676d7444d4fc3f319403ab64818":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cd43b4efe6628fd036122aba106fce2091f05676d7444d4fc3f319403ab64818","unstructured":"unresolved","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/event_id","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/event_id"]},
"group#e99d6496927654acc32bd611d3e8fc2253791a4a152c5b4e5cdc4768d84788a4":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"e99d6496927654acc32bd611d3e8fc2253791a4a152c5b4e5cdc4768d84788a4","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/event_hash","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/event_hash"]},
"group#eb99d7de822aeb8edbcf74668f3e4492af185473dd50a3f95899e39cb886e151":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"eb99d7de822aeb8edbcf74668f3e4492af185473dd50a3f95899e39cb886e151","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/prev_hash","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/prev_hash"]},
"group#42cb8009eff87576433e72e74919a6c9c4dbb5b692973025a312a36ef09b318a":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_920","chunk_sha256":"b8b21b95b88319948d76d2cd9f9e4053d2e75445cecda2cc35585953dd4512f7","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"42cb8009eff87576433e72e74919a6c9c4dbb5b692973025a312a36ef09b318a","unstructured":"unresolved","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/timestamp","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/timestamp"]},
"group#2a32387daf1ccc12a0d3b1944403ac76eeb3193670086f88db6559be9a630c1a":{"direct_pii":"unresolved","domain":"audit","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"2a32387daf1ccc12a0d3b1944403ac76eeb3193670086f88db6559be9a630c1a","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/actor_id","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/actor_id"]},
"group#714bf1628a64cd94e7489d8e075c2a756b4148bfa57d7dc91a7d0e884910cb30":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"714bf1628a64cd94e7489d8e075c2a756b4148bfa57d7dc91a7d0e884910cb30","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/capability_id","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/capability_id"]},
"group#3d8b157ed3946a5f66e2aef8bb681df1e3da3242710808c4895f0eca04f0f096":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d8b157ed3946a5f66e2aef8bb681df1e3da3242710808c4895f0eca04f0f096","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/plugin_id","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/plugin_id"]},
"group#eec3f1245fee59aab145004673fb7934797aa4bb730c717c0b7fd1684a75213c":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"eec3f1245fee59aab145004673fb7934797aa4bb730c717c0b7fd1684a75213c","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/method_name","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/method_name"]},
"group#12f3529c5437552cc6ca3e95a16f3d22acde7366914f6386d931bec91d0c707e":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_398","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"12f3529c5437552cc6ca3e95a16f3d22acde7366914f6386d931bec91d0c707e","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/operation_type","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/operation_type"]},
"group#544b2ee7f45b9902735b1403ab7a45ddd0aafdab5af4033405979859c00916a0":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"544b2ee7f45b9902735b1403ab7a45ddd0aafdab5af4033405979859c00916a0","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/target","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/target"]},
"group#d1d6866b1c890a8d9929537ac2ab96cc404113e847b81f456b8eafb3df1c7802":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1d6866b1c890a8d9929537ac2ab96cc404113e847b81f456b8eafb3df1c7802","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/tags_touched","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/tags_touched"]},
"group#9ec946295e972d875fafc8f45327d56a3ec73b105541bdf323f538ec8fb23466":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9ec946295e972d875fafc8f45327d56a3ec73b105541bdf323f538ec8fb23466","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/decision","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/decision"]},
"group#5c9f82aec160916b8ef81e1dc4ab631c006b3730e0396c6f4c533a5aecc9dac1":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"5c9f82aec160916b8ef81e1dc4ab631c006b3730e0396c6f4c533a5aecc9dac1","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/input_patch_hash","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/input_patch_hash"]},
"group#89944d33d192df9d2f002518dbf40eeaab0dbc72368063fa69a448032e712f07":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"89944d33d192df9d2f002518dbf40eeaab0dbc72368063fa69a448032e712f07","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/result_effective_hash","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/result_effective_hash"]},
"group#e0c9c6e91a8ed2ffb5cabd7711b35d6ad1a41aaa9e8c7e725086892a0cb11d32":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_465","chunk_sha256":"a15ba5a1f561b94fe05e3adcc71852d82e3101010aada071c6eadbd6f2585a4b","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"e0c9c6e91a8ed2ffb5cabd7711b35d6ad1a41aaa9e8c7e725086892a0cb11d32","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/properties/events"]},
"group#fdfbfb4c37f96b640087f03bbd286cd5539c9985d1e5f7af100c6759817d6daf":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdfbfb4c37f96b640087f03bbd286cd5539c9985d1e5f7af100c6759817d6daf","unstructured":"no","targets":["method_result:query_events#/methods/query_events/returns/properties/has_more"]},
"group#d2b14ed506995e28b73ac03bc47d9c071d4b1a6b67c273344a4974805b2c08d1":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d2b14ed506995e28b73ac03bc47d9c071d4b1a6b67c273344a4974805b2c08d1","unstructured":"no","targets":["method_result:query_events#/methods/query_events/returns/properties/total_in_chain"]},
"group#8e904783d0ce6e6db0d0e23fc2e17e82a364f9ab4ea0204818c6740f26da47c7":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"8e904783d0ce6e6db0d0e23fc2e17e82a364f9ab4ea0204818c6740f26da47c7","unstructured":"yes","targets":["method_input:search_own_events#/methods/search_own_events/args/properties/query"]},
"group#c0e842e53680075226cd1e60a16eda9a1ab0254d0199bbc6ab544a41ca2081a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0e842e53680075226cd1e60a16eda9a1ab0254d0199bbc6ab544a41ca2081a8","unstructured":"no","targets":["method_input:search_own_events#/methods/search_own_events/args/properties/limit"]},
"group#2e0ae2480669b64747219cb5e0a2f24c847795cf2bfad273db53405da6cb434c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2e0ae2480669b64747219cb5e0a2f24c847795cf2bfad273db53405da6cb434c","unstructured":"no","targets":["method_result:search_own_events#/methods/search_own_events/returns/$defs/EvidenceMatch/properties/score"]},
"group#1992f8b8bf920b1067c4dbfa04c57337b4f16156b71a4be5718c8397addb695e":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1992f8b8bf920b1067c4dbfa04c57337b4f16156b71a4be5718c8397addb695e","unstructured":"yes","targets":["method_result:search_own_events#/methods/search_own_events/returns/$defs/EvidenceMatch/properties/event"]},
"group#6f457ce69a059ba82045adbedfd3b17213730e580fd5a4a8a191b5f93650bc5c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f457ce69a059ba82045adbedfd3b17213730e580fd5a4a8a191b5f93650bc5c","unstructured":"yes","targets":["method_result:search_own_events#/methods/search_own_events/returns/properties/embedding_model"]},
"group#f4974b97f0eacb422feb87ef5cad5c5235c17bcb460145b0eea8bffd4c9ecdc0":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f4974b97f0eacb422feb87ef5cad5c5235c17bcb460145b0eea8bffd4c9ecdc0","unstructured":"no","targets":["method_result:search_own_events#/methods/search_own_events/returns/properties/rejected_hits"]},
"group#495ea2b1c4586eaa17dda506d90cc8fc2c1f9d32c16059d4b1d2e24804da5b5c":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"495ea2b1c4586eaa17dda506d90cc8fc2c1f9d32c16059d4b1d2e24804da5b5c","unstructured":"no","targets":["method_input:verify_chain#/methods/verify_chain/args/properties/from_event_id"]},
"group#b816073e1dfcddd3646308d89909f436fa120c70c460a8eea0521b95dfc57663":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b816073e1dfcddd3646308d89909f436fa120c70c460a8eea0521b95dfc57663","unstructured":"no","targets":["method_input:verify_chain#/methods/verify_chain/args/properties/to_event_id"]},
"group#694ca3b1789876d94b437ce99e09b198d4206bad6a11e54da848b8d9d1a21ea4":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"694ca3b1789876d94b437ce99e09b198d4206bad6a11e54da848b8d9d1a21ea4","unstructured":"no","targets":["method_result:verify_chain#/methods/verify_chain/returns/properties/valid"]},
"group#5eaae028b772c81916c67a52d0a8e0b50466fc23d7737c65a3787de1ab251b44":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5eaae028b772c81916c67a52d0a8e0b50466fc23d7737c65a3787de1ab251b44","unstructured":"no","targets":["method_result:verify_chain#/methods/verify_chain/returns/properties/events_verified"]},
"group#c99d9aebe789ad202dfc8dfa24125c4508d66d9ec72e80de0e4c9d857bf9795a":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c99d9aebe789ad202dfc8dfa24125c4508d66d9ec72e80de0e4c9d857bf9795a","unstructured":"yes","targets":["method_result:verify_chain#/methods/verify_chain/returns/properties/errors"]},
"group#6dcea133b39cb41c77566f8fb25ec3610afeefb25bc8a8a17845793eafa769f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6dcea133b39cb41c77566f8fb25ec3610afeefb25bc8a8a17845793eafa769f2","unstructured":"yes","targets":["method_input:seal_report#/methods/seal_report/args/properties/run_id","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/run_id","state#/fields/seal/field_type/one_of/0/object/run_id"]},
"group#333a8071044ccbaa78282152a42afbf3c07ee584cb0d91defe135f42bc369c6c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"333a8071044ccbaa78282152a42afbf3c07ee584cb0d91defe135f42bc369c6c","unstructured":"yes","targets":["method_input:seal_report#/methods/seal_report/args/properties/agent","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/agent","state#/fields/seal/field_type/one_of/0/object/agent"]},
"group#c6ccf4f682ec6a730934bfc9734ff8ca07b8fc5aea9ec06076a03bf76666aa02":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6ccf4f682ec6a730934bfc9734ff8ca07b8fc5aea9ec06076a03bf76666aa02","unstructured":"yes","targets":["method_input:seal_report#/methods/seal_report/args/properties/task","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/task","state#/fields/seal/field_type/one_of/0/object/task"]},
"group#8a7ad2e2e5bffa3614c8c539b7a649b23ef0d6cbaa56d2b616f3049657f2d651":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a7ad2e2e5bffa3614c8c539b7a649b23ef0d6cbaa56d2b616f3049657f2d651","unstructured":"yes","targets":["method_input:seal_report#/methods/seal_report/args/properties/status","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/status","state#/fields/seal/field_type/one_of/0/object/status"]},
"group#4c522912193295fbe3e7e377a626c28f72101041ca1123fa294f720bdd8e5828":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2037","chunk_sha256":"a15ba5a1f561b94fe05e3adcc71852d82e3101010aada071c6eadbd6f2585a4b","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"4c522912193295fbe3e7e377a626c28f72101041ca1123fa294f720bdd8e5828","unstructured":"yes","targets":["method_input:seal_report#/methods/seal_report/args/properties/summary","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/summary","state#/fields/seal/field_type/one_of/0/object/summary"]},
"group#c015da877d655a353e08e99980c06e3dccf0d0218a5438c09cb7563599c0c6b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c015da877d655a353e08e99980c06e3dccf0d0218a5438c09cb7563599c0c6b5","unstructured":"yes","targets":["method_input:seal_report#/methods/seal_report/args/properties/commits","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/commits","state#/fields/seal/field_type/one_of/0/object/commits"]},
"group#11d56e7328f96b71fcdded864106a8e1c6dd93ea4f4c769d56415a18b4c4ce54":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11d56e7328f96b71fcdded864106a8e1c6dd93ea4f4c769d56415a18b4c4ce54","unstructured":"yes","targets":["method_input:seal_report#/methods/seal_report/args/properties/next","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/next","state#/fields/seal/field_type/one_of/0/object/next"]},
"group#4e4572c20d772246a763b284581a5d0b85aba74c5f413f1164ea53ca9c4095df":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e4572c20d772246a763b284581a5d0b85aba74c5f413f1164ea53ca9c4095df","unstructured":"yes","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/run_id","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/run_id","state#/fields/seal/field_type/one_of/1/object/run_id"]},
"group#71c885f9b4bfc2590e251265c8b32eacd9616c177aaddcbf8c5c26ccecde9b5e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"71c885f9b4bfc2590e251265c8b32eacd9616c177aaddcbf8c5c26ccecde9b5e","unstructured":"yes","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/agent","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/agent","state#/fields/seal/field_type/one_of/1/object/agent"]},
"group#13988cf0881fdd9762dee478fb9cc96afc52e9eae5751a6401d8b9b3a750d36c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"13988cf0881fdd9762dee478fb9cc96afc52e9eae5751a6401d8b9b3a750d36c","unstructured":"yes","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/tool","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/tool","state#/fields/seal/field_type/one_of/1/object/tool"]},
"group#f26eb4e2ed76bd1837ed46cc882f45b4258419ebcbe3aece0d81b866b271a3b3":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f26eb4e2ed76bd1837ed46cc882f45b4258419ebcbe3aece0d81b866b271a3b3","unstructured":"yes","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/input","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/input","state#/fields/seal/field_type/one_of/1/object/input"]},
"group#55894f6cb10e3af01d30bb344cd9928c21d4d447ef148ca97a06b583e0d024ab":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_909","chunk_sha256":"965af178a63e92d86f0da1b6cc13fa1fb9262ac218ab219c9c597bf2c5bac202","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"55894f6cb10e3af01d30bb344cd9928c21d4d447ef148ca97a06b583e0d024ab","unstructured":"yes","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/outcome","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/outcome","state#/fields/seal/field_type/one_of/1/object/outcome"]},
"group#abc2e7be44cae22814a44fdffbb31be0feeeb1b83ed61383e9046161ea210da5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"abc2e7be44cae22814a44fdffbb31be0feeeb1b83ed61383e9046161ea210da5","unstructured":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/properties/ok","method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/ok","state#/fields/seal/field_type/one_of/1/object/ok"]},
"group#915664284dd66efc27be271bf07a08d8af524db7c156df8d89e7ddaff4cf1ea9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"915664284dd66efc27be271bf07a08d8af524db7c156df8d89e7ddaff4cf1ea9","unstructured":"no","targets":["method_result:seal_report#/methods/seal_report/returns/properties/kind","method_result:seal_tool_call#/methods/seal_tool_call/returns/properties/kind"]},
"group#395710ddc83076338878de810fa57505f8ab9f87401b04ae570092081772c02d":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"395710ddc83076338878de810fa57505f8ab9f87401b04ae570092081772c02d","unstructured":"yes","targets":["method_input:comment_seal#/methods/comment_seal/args/properties/event_hash"]},
"group#ca249302a1cca7e13b084eeb323168351517ac65f8eafa150290df717399e051":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ca249302a1cca7e13b084eeb323168351517ac65f8eafa150290df717399e051","unstructured":"yes","targets":["method_input:comment_seal#/methods/comment_seal/args/properties/text"]},
"group#e062cef283d867031fc21330ff19ecff11744aa6362a287c7999152cbe3d2bb8":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e062cef283d867031fc21330ff19ecff11744aa6362a287c7999152cbe3d2bb8","unstructured":"yes","targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/comment_id","method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/comment_id"]},
"group#325a0c908cde9376e793665bae91a1666ba406f357d26460b2738200c7438857":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"325a0c908cde9376e793665bae91a1666ba406f357d26460b2738200c7438857","unstructured":"yes","targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/author","method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/author"]},
"group#0533b8cbd2fc4bf6f95976f4097072b082ef3521278c3c27e7e4c4df54cda3a9":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0533b8cbd2fc4bf6f95976f4097072b082ef3521278c3c27e7e4c4df54cda3a9","unstructured":"unresolved","targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/created_at","method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/created_at"]},
"group#3584ab577e222e53572f0b0552ccf7242e4f0fbe6d626b2e55a5a4f034c3c223":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3584ab577e222e53572f0b0552ccf7242e4f0fbe6d626b2e55a5a4f034c3c223","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/text"]},
"group#dd72c6ffcdc9f6bd85509324f73ccae8868865ad4b9323eb2c9c185a9dad43d5":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd72c6ffcdc9f6bd85509324f73ccae8868865ad4b9323eb2c9c185a9dad43d5","unstructured":"no","targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/authoritative","method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/properties/authoritative"]},
"group#9c7ad3c77b09f169542e4cff5c8db5ccb638b57864fbeb12a0c478d1611dfb8a":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c7ad3c77b09f169542e4cff5c8db5ccb638b57864fbeb12a0c478d1611dfb8a","unstructured":"yes","targets":["method_input:list_seals#/methods/list_seals/args/properties/run_id"]},
"group#12b25aa93a9c52ccf1f744625f85815836442fa0838b0b56f630e7a6f271edbb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12b25aa93a9c52ccf1f744625f85815836442fa0838b0b56f630e7a6f271edbb","unstructured":"no","targets":["method_input:list_seals#/methods/list_seals/args/properties/limit"]},
"group#66bf25d8de88fcc4eef8ae625f1d6ba22b1be4f3c7ed179689098b843a394783":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66bf25d8de88fcc4eef8ae625f1d6ba22b1be4f3c7ed179689098b843a394783","unstructured":"yes","targets":["state#/fields/seal_signature/field_type/object/on_behalf_of"]},
"group#c7476e84ba54b98b2515c679f50702970e8c4462284f5ad879f01739728c7000":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_1","chunk_sha256":"e1e3084e997b947ce975479c0c79c9c649f51a804a4b1fc198c5c1c79fcb183b","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"c7476e84ba54b98b2515c679f50702970e8c4462284f5ad879f01739728c7000","unstructured":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/event_id"]},
"group#75ced6a9983a94f7d778c6c1a3459af4e3cf1b12220c666be6aa105476812673":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"75ced6a9983a94f7d778c6c1a3459af4e3cf1b12220c666be6aa105476812673","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/event_hash"]},
"group#61ea2bac5c1732d6558290e0013b15dd2f755d7a63464a13b1ff7c71f21cf26a":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"61ea2bac5c1732d6558290e0013b15dd2f755d7a63464a13b1ff7c71f21cf26a","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/prev_hash"]},
"group#dac4cd33f8e52c9e64816eab6a71da2d3a624dd4252a96ec10ce2f00a88a8f7a":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_8","chunk_sha256":"747467d7788db1e9eb15cc6f754f765c12cbd28f0dc2a032b11e71cbb53a0153","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"dac4cd33f8e52c9e64816eab6a71da2d3a624dd4252a96ec10ce2f00a88a8f7a","unstructured":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/timestamp"]},
"group#9bfeec83e521338213a787817823dfef550692d1a9325cfb7f0d7b4a257f4ea2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"9bfeec83e521338213a787817823dfef550692d1a9325cfb7f0d7b4a257f4ea2","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/actor_id"]},
"group#4783603681d0e36a99728085ff11a78011b3d3697518c43e207b98b144126d4a":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4783603681d0e36a99728085ff11a78011b3d3697518c43e207b98b144126d4a","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/operation_id"]},
"group#b43cda5eb4805ee9c620f4e7d966ad83a1478be6ec1d5c7ccf12328575c54d64":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b43cda5eb4805ee9c620f4e7d966ad83a1478be6ec1d5c7ccf12328575c54d64","unstructured":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/seal"]},
"group#f2d7c26622fdcb8c851148166f0736197604f250a9e15f0769bf1dca14e83873":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_936b37bf7b49e9194d6762b0_structured-v3_7","chunk_sha256":"77527d8d019025ef72a598d61b1e74ab21ff52cba7f8558c1244374fb1415bfe","source_sha256":"6f625a5a593220be8698419e7e286ed92e6c70a0e996fb23cfb6103965cafb43","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/contributing/maintenance_releases.md","version_id":"ver_936b37bf7b49e9194d6762b0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f2d7c26622fdcb8c851148166f0736197604f250a9e15f0769bf1dca14e83873","unstructured":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/signature"]},
"group#f301c0c7415e6fbbdbb82ae19ad33d6b48b346cf68a0fa579ae490e1e5731440":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f301c0c7415e6fbbdbb82ae19ad33d6b48b346cf68a0fa579ae490e1e5731440","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/comments"]},
"group#7e14a9821de25af16b1c089eb5d518a11ca3ceb30f76cfd5fbdf2cffaab5ab71":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7e14a9821de25af16b1c089eb5d518a11ca3ceb30f76cfd5fbdf2cffaab5ab71","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/run_id"]},
"group#f47d4b5d2051f88d7043093f603fb599d64c3455425bdbd468858f90be12ea50":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f47d4b5d2051f88d7043093f603fb599d64c3455425bdbd468858f90be12ea50","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/report"]},
"group#92f30b2c6dfb29602e29bf43d99e3598e909260e65ee4b4231495bcbbc87875a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"92f30b2c6dfb29602e29bf43d99e3598e909260e65ee4b4231495bcbbc87875a","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/tool_calls"]},
"group#9f30a1e104653d46d66ee2a1f0e54c4f88ad27bb98fb42ce919a5d5816fd7100":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f30a1e104653d46d66ee2a1f0e54c4f88ad27bb98fb42ce919a5d5816fd7100","unstructured":"no","targets":["method_result:list_seals#/methods/list_seals/returns/properties/has_more"]},
"group#33679a66a65b538e515997fa3fe65af41471f3e59daafe1689a2ae076b0feb8a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"33679a66a65b538e515997fa3fe65af41471f3e59daafe1689a2ae076b0feb8a","unstructured":"unresolved","targets":["state#/fields/status"]},
"group#a506d88d1783f0e2fe621697a893a6614a3b1f13461dab6b8789c234c4890d8d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a506d88d1783f0e2fe621697a893a6614a3b1f13461dab6b8789c234c4890d8d","unstructured":"yes","targets":["state#/fields/base_path"]},
"group#e2b363dcae7b30547380b719a5987e2dd64a441c460b7ec0d477609241f5cbda":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2b363dcae7b30547380b719a5987e2dd64a441c460b7ec0d477609241f5cbda","unstructured":"yes","targets":["state#/fields/seal"]},
"group#62eb7217ed17cadcdb47b3c25bb36efdb1a92112e38c5bff86846f87116196e2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45dd0d3054f2d37f02d96b36_structured-v3_1","chunk_sha256":"f7f033ba25841b36f1ae2174020ae0819980dfad4ef71683cce9ea633d6a22f0","source_sha256":"f497baad251d5b629c5153960ab53c92b796859bd0ab142264177109ceaf6a3e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-package/v1.md","version_id":"ver_45dd0d3054f2d37f02d96b36"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"62eb7217ed17cadcdb47b3c25bb36efdb1a92112e38c5bff86846f87116196e2","unstructured":"yes","targets":["state#/fields/seal_signature"]},
"group#afcf2a2bc99d436ddad5243d91fd3cb44f3430dd5abe66cf61229040ac60face":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"afcf2a2bc99d436ddad5243d91fd3cb44f3430dd5abe66cf61229040ac60face","unstructured":"yes","targets":["state#/fields/seal/field_type/one_of/0"]},
"group#a4e206acd138d1a446b96a9e413fa32b98c82c04294f1faf82fb765b0cc37b07":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4e206acd138d1a446b96a9e413fa32b98c82c04294f1faf82fb765b0cc37b07","unstructured":"yes","targets":["state#/fields/seal/field_type/one_of/0/object/commits/field_type/array"]},
"group#7deccd27416ec6164e59e96ee95e1021eed77802bf8a85d9a636b5a84970691a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7deccd27416ec6164e59e96ee95e1021eed77802bf8a85d9a636b5a84970691a","unstructured":"no","targets":["state#/fields/seal/field_type/one_of/0/object/kind"]},
"group#e9ebc764f233bd623338abafa95e3f45d8d74c663b252ee3287f51e158e7283c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9ebc764f233bd623338abafa95e3f45d8d74c663b252ee3287f51e158e7283c","unstructured":"unresolved","targets":["state#/fields/seal/field_type/one_of/1"]},
"group#295b42889f93d1ebf7b32efbef7198d4819b0ae38a8baa987208e2a87970fef4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"295b42889f93d1ebf7b32efbef7198d4819b0ae38a8baa987208e2a87970fef4","unstructured":"no","targets":["state#/fields/seal/field_type/one_of/1/object/kind"]},
"group#ac79f4cf3fdafcaa7bb007cbc210d88ef46b3f381b3e9656aec9ae7526ca1445":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac79f4cf3fdafcaa7bb007cbc210d88ef46b3f381b3e9656aec9ae7526ca1445","unstructured":"yes","targets":["state#/fields/seal_signature/field_type/object/binding"]},
"group#310e3f61f73d7ceb13fc13add690f8b97bb08f5e0b256283319832e35e573411":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"310e3f61f73d7ceb13fc13add690f8b97bb08f5e0b256283319832e35e573411","unstructured":"yes","targets":["state#/fields/seal_signature/field_type/object/operation_id"]},
"group#841f00fbe24f073390634d0600d0764ea8c7cbc87b68bd96d4031e4c6b6fd53d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"841f00fbe24f073390634d0600d0764ea8c7cbc87b68bd96d4031e4c6b6fd53d","unstructured":"yes","targets":["state#/fields/seal_signature/field_type/object/signature"]},
"group#eba81033cbab561725bf3d4e15a133ecaf94fa49bbc69efc7e095a0bf6a08307":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eba81033cbab561725bf3d4e15a133ecaf94fa49bbc69efc7e095a0bf6a08307","unstructured":"yes","targets":["method_input:comment_seal#/methods/comment_seal/args"]},
"group#6463410be4a0c3087bfdd8daf374b9a2ef651d89b34229f5d88f4cd8814b0034":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6463410be4a0c3087bfdd8daf374b9a2ef651d89b34229f5d88f4cd8814b0034","unstructured":"no","targets":["method_input:comment_seal#/methods/comment_seal/args/additionalProperties"]},
"group#fd78d3c44906ebea39e3a5d68d3c2cc4fc5049aa8c49002a82cb9bbdc8b1e68e":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd78d3c44906ebea39e3a5d68d3c2cc4fc5049aa8c49002a82cb9bbdc8b1e68e","unstructured":"yes","targets":["method_result:comment_seal#/methods/comment_seal/returns"]},
"group#a57c7efb8d3b7d0c86c4ef3b1928b63ebe3ac21bfb3c224a3e8ecca128953e79":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a57c7efb8d3b7d0c86c4ef3b1928b63ebe3ac21bfb3c224a3e8ecca128953e79","unstructured":"no","targets":["method_result:comment_seal#/methods/comment_seal/returns/additionalProperties"]},
"group#c688e6e9861610e6796a2bb78fd214b28691724e67926e137ce6b433848a3982":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c688e6e9861610e6796a2bb78fd214b28691724e67926e137ce6b433848a3982","unstructured":"yes","targets":["method_result:comment_seal#/methods/comment_seal/returns/properties/text"]},
"group#70988b303a911d830df162a04ff5e84b3211b2e6909a28caca77f037e2451d31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70988b303a911d830df162a04ff5e84b3211b2e6909a28caca77f037e2451d31","unstructured":"no","targets":["method_input:list_seals#/methods/list_seals/args"]},
"group#a54a03f31e4adb490690d19b52e6281afb7d52bf511eeffc706586be05b56533":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a54a03f31e4adb490690d19b52e6281afb7d52bf511eeffc706586be05b56533","unstructured":"no","targets":["method_input:list_seals#/methods/list_seals/args/additionalProperties"]},
"group#c4cdc98752b3c9639c16cbc79c2e9bd54250ff2e18603a9e865d1104033eaf48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4cdc98752b3c9639c16cbc79c2e9bd54250ff2e18603a9e865d1104033eaf48","unstructured":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns"]},
"group#4b416220bdd7a7727a0997413f10a851842557ccdb9db2743159e76e085c173c":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4b416220bdd7a7727a0997413f10a851842557ccdb9db2743159e76e085c173c","unstructured":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal"]},
"group#4ef95ecad698ecdddc9ff8b580e9e16bf188debcf598673145bf48623689d83d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ef95ecad698ecdddc9ff8b580e9e16bf188debcf598673145bf48623689d83d","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0"]},
"group#7e5fbcf4180a150b7b89633ad680aa675f89f61b97ec314aaa37106337c5344c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7e5fbcf4180a150b7b89633ad680aa675f89f61b97ec314aaa37106337c5344c","unstructured":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/additionalProperties"]},
"group#f8dec3b97e1fa38bb68b1befce1c3986c80e4e4b0797e13931643f69504e87cd":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8dec3b97e1fa38bb68b1befce1c3986c80e4e4b0797e13931643f69504e87cd","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/commits/items"]},
"group#66dd62b9d359808d4e628553f2244639787963c801e4f31d572c12b6db50dce3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66dd62b9d359808d4e628553f2244639787963c801e4f31d572c12b6db50dce3","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/0/properties/kind"]},
"group#e92639c0315b8b37c07df23cc7b1726bf7fed3b1748bf6192e2b44b9e973e455":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e92639c0315b8b37c07df23cc7b1726bf7fed3b1748bf6192e2b44b9e973e455","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1"]},
"group#f670b869c2f0abf05cf750bedbfbb4ed4c88c8464b63c68da59931c29dc0b222":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f670b869c2f0abf05cf750bedbfbb4ed4c88c8464b63c68da59931c29dc0b222","unstructured":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/additionalProperties"]},
"group#969a4d9f94b6218e0c829b14b93aa3bdc85118fff1a4ea16fc9d25f7f0803a7a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"969a4d9f94b6218e0c829b14b93aa3bdc85118fff1a4ea16fc9d25f7f0803a7a","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/Seal/oneOf/1/properties/kind"]},
"group#008941894821208d53a25e9b435ab49f9785c5e2eb3dadaa2bb89c197b150be7":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"008941894821208d53a25e9b435ab49f9785c5e2eb3dadaa2bb89c197b150be7","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealComment"]},
"group#3dfd5f3af17b8cf3529aa1804f2677664699ff48a2e1f46df6cc7ab09dec0c93":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3dfd5f3af17b8cf3529aa1804f2677664699ff48a2e1f46df6cc7ab09dec0c93","unstructured":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealComment/additionalProperties"]},
"group#5d6694312256ebadabf82c72d473ace5ee277c91d609c093e21188c99a41b3ee":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5d6694312256ebadabf82c72d473ace5ee277c91d609c093e21188c99a41b3ee","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry"]},
"group#a0f98ac3404c743a5f9a8d3e581b72e9fe4ba7ca8a0b524862f3c2a4b3ef4cd5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0f98ac3404c743a5f9a8d3e581b72e9fe4ba7ca8a0b524862f3c2a4b3ef4cd5","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedEntry/properties/comments/items"]},
"group#fda66f4780cc2f7a6769e4d9fdc6da494fc7957257f3715d65be4cd690b763f1":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fda66f4780cc2f7a6769e4d9fdc6da494fc7957257f3715d65be4cd690b763f1","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun"]},
"group#3f0e03e55463fd55ee9566c2bdbc4e02cdf3e380ba5edd1b5e1d84d896083ce2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"3f0e03e55463fd55ee9566c2bdbc4e02cdf3e380ba5edd1b5e1d84d896083ce2","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/report/anyOf/0"]},
"group#f49aee69d9a693e2adba9053f4d3623a78ecf76622bc117b6fc0dceee8cf5dfe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f49aee69d9a693e2adba9053f4d3623a78ecf76622bc117b6fc0dceee8cf5dfe","unstructured":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/report/anyOf/1"]},
"group#0b8e1f84866ecd4821560a56ab8233ea4d8b57416789822a5412ab4282ac3050":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b8e1f84866ecd4821560a56ab8233ea4d8b57416789822a5412ab4282ac3050","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SealedRun/properties/tool_calls/items"]},
"group#633ae9857706593238d7f72a1593a53ad2bb5487652170011844724571012022":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_dd3833fdbd2e2c9fa867f51e_structured-v3_4","chunk_sha256":"fd886d197a01b30732c2754bf994d50a27a227ff1cb7d1e2d213bb9426458908","source_sha256":"ce5af374558db3aebcf0e200750b1367d53e3284d4eccddd8005cdf12897b531","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-signing/v1.md","version_id":"ver_dd3833fdbd2e2c9fa867f51e"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"633ae9857706593238d7f72a1593a53ad2bb5487652170011844724571012022","unstructured":"no","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus"]},
"group#7cb9a40fdc96e23eb102a500180af1e6f8fd151cbccd926aab5d6f88066e2c66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7cb9a40fdc96e23eb102a500180af1e6f8fd151cbccd926aab5d6f88066e2c66","unstructured":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/0"]},
"group#4ec4cecad70d7112d0be4341cad30d5422287493c2ab9892fb2330da33b5b21f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ec4cecad70d7112d0be4341cad30d5422287493c2ab9892fb2330da33b5b21f","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/0/properties/status"]},
"group#dc64a22a85a7b388a5c4c4318851d511a5cb779e60fd6fc24a294f37f34f3ff9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc64a22a85a7b388a5c4c4318851d511a5cb779e60fd6fc24a294f37f34f3ff9","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/1"]},
"group#c2ea85889a719d8a68b911170ac55bd10cee5fc5887109580baecbc9b68ccfa2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2ea85889a719d8a68b911170ac55bd10cee5fc5887109580baecbc9b68ccfa2","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/1/properties/perspective_pubkey"]},
"group#3b42553c3e9d4bcd8daccbf6d953eaef03222fcf8c0feb1454459d0dcacd39ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b42553c3e9d4bcd8daccbf6d953eaef03222fcf8c0feb1454459d0dcacd39ae","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/1/properties/status"]},
"group#74024839e4cd285935cfa5e7a036cede3a388d892353d7dcc2371a45d1c788f0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74024839e4cd285935cfa5e7a036cede3a388d892353d7dcc2371a45d1c788f0","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/2"]},
"group#c0fa0fae94858ed5ed39e73caf2722694cbb8201be65c509ec618abba8799223":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"c0fa0fae94858ed5ed39e73caf2722694cbb8201be65c509ec618abba8799223","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/2/properties/on_behalf_of"]},
"group#d257eea12d6ffaff85af7bbb47285b5bf47be0e7a649a0ca686e9201ee1ae4b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d257eea12d6ffaff85af7bbb47285b5bf47be0e7a649a0ca686e9201ee1ae4b8","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/2/properties/perspective_pubkey"]},
"group#098562db2ef7eaa7036ea80972ba79d162d0d290372f6e6715796f7735cc9188":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"098562db2ef7eaa7036ea80972ba79d162d0d290372f6e6715796f7735cc9188","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/2/properties/status"]},
"group#c8e59419b8c311f95710522cf9befae496bb92f1c5edf6a05521a32a1bb64213":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8e59419b8c311f95710522cf9befae496bb92f1c5edf6a05521a32a1bb64213","unstructured":"unresolved","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/3"]},
"group#84f67a4429d1a7f7e341606c5c35ff9fd82592ca4cb6269b5ade53ffacedaf99":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84f67a4429d1a7f7e341606c5c35ff9fd82592ca4cb6269b5ade53ffacedaf99","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/3/properties/reason"]},
"group#fef015f611415d44cf490762d5a8460089ba5454b01d6a70689d7cf6b9a1607d":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fef015f611415d44cf490762d5a8460089ba5454b01d6a70689d7cf6b9a1607d","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/$defs/SignatureStatus/oneOf/3/properties/status"]},
"group#e8d7dc47f84847cc7de47f92100091d21575e3ecd1f8b805d5e3fa4611ae758c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e8d7dc47f84847cc7de47f92100091d21575e3ecd1f8b805d5e3fa4611ae758c","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/properties/runs"]},
"group#534864a7c9c562a75439f788564b714f869b51ea1a6ec3ae5f01430e3ce2a233":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"534864a7c9c562a75439f788564b714f869b51ea1a6ec3ae5f01430e3ce2a233","unstructured":"yes","targets":["method_result:list_seals#/methods/list_seals/returns/properties/runs/items"]},
"group#48f65c788fe5eeaec95cee9592e04fdfd3c4f41ae600466c4b0c6a4cc08ba7b1":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_db79870fcd0bbb3af6509698_structured-v3_1","chunk_sha256":"1717a17456aa5074267767bba20c3efd5bd7458cd090ebae4ccf0555374be877","source_sha256":"ad1a439d70503d5d12d804157aa38cbe39e219765a1e9567365ef10462297372","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-2.md","version_id":"ver_db79870fcd0bbb3af6509698"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"48f65c788fe5eeaec95cee9592e04fdfd3c4f41ae600466c4b0c6a4cc08ba7b1","unstructured":"yes","targets":["method_input:query_events#/methods/query_events/args"]},
"group#ed31460c837e40466b53eb4ba793ee5dc58f9e5f2a18c322e386f74ed64630c8":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_db79870fcd0bbb3af6509698_structured-v3_1","chunk_sha256":"1717a17456aa5074267767bba20c3efd5bd7458cd090ebae4ccf0555374be877","source_sha256":"ad1a439d70503d5d12d804157aa38cbe39e219765a1e9567365ef10462297372","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-2.md","version_id":"ver_db79870fcd0bbb3af6509698"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"ed31460c837e40466b53eb4ba793ee5dc58f9e5f2a18c322e386f74ed64630c8","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns"]},
"group#94a586ef751e176b668de1f52d759557ad13554dad193d4be4a1518e786e5718":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_db79870fcd0bbb3af6509698_structured-v3_1","chunk_sha256":"1717a17456aa5074267767bba20c3efd5bd7458cd090ebae4ccf0555374be877","source_sha256":"ad1a439d70503d5d12d804157aa38cbe39e219765a1e9567365ef10462297372","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-2.md","version_id":"ver_db79870fcd0bbb3af6509698"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"94a586ef751e176b668de1f52d759557ad13554dad193d4be4a1518e786e5718","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord"]},
"group#5342c7115b8197afe864798da97cee61a95f92a2a7f6b271bce98effb6714a46":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5342c7115b8197afe864798da97cee61a95f92a2a7f6b271bce98effb6714a46","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/$defs/AuditEventRecord/properties/tags_touched/items","method_result:search_own_events#/methods/search_own_events/returns/$defs/AuditEventRecord/properties/tags_touched/items"]},
"group#d5737ce90cc070bc8bb8941d5acd4db34203079c3ca8a45120131235476c7c54":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_466","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d5737ce90cc070bc8bb8941d5acd4db34203079c3ca8a45120131235476c7c54","unstructured":"yes","targets":["method_result:query_events#/methods/query_events/returns/properties/events/items"]},
"group#b911cfb351880b72bc06a70b43135fa95d1b88e8db29963832bdd5f308bad737":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b911cfb351880b72bc06a70b43135fa95d1b88e8db29963832bdd5f308bad737","unstructured":"yes","targets":["method_input:seal_report#/methods/seal_report/args"]},
"group#58fd81c382d4bdac3bbf9d56227075b0a1b299adca1f00920495e2302fd697e1":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_0","chunk_sha256":"48dedab0ea5bbdb7da3531c487fadd72be6645371be888bd8c68471477cd42b6","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"58fd81c382d4bdac3bbf9d56227075b0a1b299adca1f00920495e2302fd697e1","unstructured":"no","targets":["method_input:seal_report#/methods/seal_report/args/additionalProperties"]},
"group#f1cd6bd216b139acf601b66a7bfc73231196f1b82abd4ee05234ef9cfba97d2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1cd6bd216b139acf601b66a7bfc73231196f1b82abd4ee05234ef9cfba97d2d","unstructured":"yes","targets":["method_input:seal_report#/methods/seal_report/args/properties/commits/items"]},
"group#3909f27ff736e114b998e17f1de6fcfb8ff06cbf19454335acebaad5b3399707":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3909f27ff736e114b998e17f1de6fcfb8ff06cbf19454335acebaad5b3399707","unstructured":"yes","targets":["method_result:seal_report#/methods/seal_report/returns"]},
"group#9a7dcc0f78ba5e908d3e4c0434aeefb5ce2233fe7ac2ab3c5f9c52210bf240bc":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_357","chunk_sha256":"728e4e3cd277ddfc724556d35c04bfe533f50d7f474657f455f8445cac486446","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9a7dcc0f78ba5e908d3e4c0434aeefb5ce2233fe7ac2ab3c5f9c52210bf240bc","unstructured":"yes","targets":["method_result:seal_report#/methods/seal_report/returns/properties/run_id"]},
"group#8765e4f42a65f15a5c65e602eeac275ea3ca0b0b672f1c777edf423052fc4c49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8765e4f42a65f15a5c65e602eeac275ea3ca0b0b672f1c777edf423052fc4c49","unstructured":"yes","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args"]},
"group#98962830643e527a661dc2d0031668dfc3f1c1c2a6d70c7dfc61883b8676e87e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98962830643e527a661dc2d0031668dfc3f1c1c2a6d70c7dfc61883b8676e87e","unstructured":"no","targets":["method_input:seal_tool_call#/methods/seal_tool_call/args/additionalProperties"]},
"group#b6f4e955cbc90c3ae449faf7cd7648cbdcb746a9f7cea06e122d5774a5f74c87":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6f4e955cbc90c3ae449faf7cd7648cbdcb746a9f7cea06e122d5774a5f74c87","unstructured":"yes","targets":["method_result:seal_tool_call#/methods/seal_tool_call/returns"]},
"group#6ef0496b1ff8b5d54dd51f8ca0287b6dea523ed7baf8b7053ae2baa5000e9a04":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6ef0496b1ff8b5d54dd51f8ca0287b6dea523ed7baf8b7053ae2baa5000e9a04","unstructured":"yes","targets":["method_result:seal_tool_call#/methods/seal_tool_call/returns/properties/run_id"]},
"group#746e6f1aa3d18955c812ab87e39d54b6931f9caae08754dbdc29c745ebf4db27":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_2471","chunk_sha256":"63a6a1af9a3a91dca92221286210080f9803db476eddb19ff694960d7d9f04a9","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"746e6f1aa3d18955c812ab87e39d54b6931f9caae08754dbdc29c745ebf4db27","unstructured":"yes","targets":["method_input:search_own_events#/methods/search_own_events/args"]},
"group#085d6104e082aceaaa27a2014fb7ca915b2f7dcb66de82456afb1001a60cb4e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"085d6104e082aceaaa27a2014fb7ca915b2f7dcb66de82456afb1001a60cb4e3","unstructured":"no","targets":["method_input:search_own_events#/methods/search_own_events/args/additionalProperties"]},
"group#0e08323f604197fbbf5fdf3eacbbc4cd1b923ed0fcb4bf25b444866cb5cfd0af":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e08323f604197fbbf5fdf3eacbbc4cd1b923ed0fcb4bf25b444866cb5cfd0af","unstructured":"yes","targets":["method_result:search_own_events#/methods/search_own_events/returns"]},
"group#08756d584b7f16e3a0dc69d2ee1402f52f176c89b72259222587d8a41accc37f":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_813","chunk_sha256":"e5fd43cf4f85be63eca496475b921195efa4c69f73807bc103ba272f79f19f95","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"08756d584b7f16e3a0dc69d2ee1402f52f176c89b72259222587d8a41accc37f","unstructured":"yes","targets":["method_result:search_own_events#/methods/search_own_events/returns/$defs/EvidenceMatch"]},
"group#60c970e9b60a0993cbc216b652f5482b76df9b3577b345d5560c2e501a0853fc":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_899","chunk_sha256":"c8f5c02a594db254a463c36109060279f72dabae2749f5b2233c7ba91a711f78","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"60c970e9b60a0993cbc216b652f5482b76df9b3577b345d5560c2e501a0853fc","unstructured":"yes","targets":["method_result:search_own_events#/methods/search_own_events/returns/properties/matches"]},
"group#27e400c06bd03701bbe58903a531b34a01752b091592a4d55486b7a32d10933f":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_886","chunk_sha256":"590d1ed6d213a20c848461f72997af05afe341968bc35284fa27f408ee8acace","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"27e400c06bd03701bbe58903a531b34a01752b091592a4d55486b7a32d10933f","unstructured":"yes","targets":["method_result:search_own_events#/methods/search_own_events/returns/properties/matches/items"]},
"group#b20c291912571fb02718fa97265c209f7539e388fd06ec16bc6293cd3e9cef20":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b20c291912571fb02718fa97265c209f7539e388fd06ec16bc6293cd3e9cef20","unstructured":"yes","targets":["method_input:verify_chain#/methods/verify_chain/args"]},
"group#835a4dff47ef6111d2ceb3244e20aa96bbe857ee60fcfb17fdc8f0adf98de31e":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"835a4dff47ef6111d2ceb3244e20aa96bbe857ee60fcfb17fdc8f0adf98de31e","unstructured":"yes","targets":["method_result:verify_chain#/methods/verify_chain/returns"]},
"group#316113ae6c228eea11bd11bfa7ea692f30fcc9b9af1cf48687163d0222083108":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"316113ae6c228eea11bd11bfa7ea692f30fcc9b9af1cf48687163d0222083108","unstructured":"yes","targets":["method_result:verify_chain#/methods/verify_chain/returns/properties/errors/items"]}
}"####,
    }
}
// End source-owned Jev field context.
