//! `livelog` StatePlugin — the live log of everything on the Snowball ledger.
//!
//! Agents post their handoff as they work (`post`): status, plan steps, what
//! blocks them, what waits on the owner, the next step, commits and one log
//! line. Each post is an ordinary ledger publication, so the handoff, the
//! sealed reports and every other call all derive from the one ledger.
//! `follow` streams the ledger after an event id (metadata only, never a
//! payload), the runs' handoffs, and optionally a host procfs reading. The
//! procfs reading is live only: it is never published or put on the ledger.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

pub const LIVELOG_POST_CAPABILITY: &str = "livelog.post";
pub const LIVELOG_READ_CAPABILITY: &str = "livelog.read";
/// Most steps one post may carry.
pub const LIVELOG_STEP_LIMIT: usize = 64;
/// Longest `follow` long-poll.
pub const LIVELOG_MAX_WAIT_SECONDS: u32 = 25;

/// Where a run stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(extend("x-oscal-subid" = "obs.service.livelog.run-status@v1"))]
pub enum RunStatus {
    Working,
    Blocked,
    Waiting,
    Done,
}

/// Where a step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(extend("x-oscal-subid" = "obs.service.livelog.step-state@v1"))]
pub enum StepState {
    Done,
    Working,
    Todo,
}

/// One step of a run's plan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.livelog.step@v1"))]
pub struct HandoffStep {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a974251d363c7113d7353646b1171a5e69247513879b11a29dcb45d53498c1e3","unstructured":"unresolved"} */ pub state: StepState,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"e39496368435ad7e3f1a72bfeff0cdfff4b6329c9336564a3126113132302f73","unstructured":"yes"} */ /// The step, and after a colon what came of it.
    pub text: String,
}

/// Input for `post` — the run's handoff as it stands now, with one log line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.livelog.post@v1"))]
pub struct HandoffPost {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_131","chunk_sha256":"444b6871acfe5027f0de0f0fb27720ff54eddb5710047d3009fa484e25c9722a","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6c9ff2693dcf4fce4b61c16bfe79915678325e2d62095d5e494687db23ff3a1f","unstructured":"yes"} */ /// The agent run; its sealed report carries the same id.
    pub run_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"274705ac1803fadffd9bda2ef7658b018e92f1b1351f55d56c52f598d69a76c4","unstructured":"yes"} */ /// Agent and model doing the work.
    pub agent: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_351","chunk_sha256":"6b8e214800f4dab62d3dc06eef48c1835045a2b1160c69aa9a7224462708aaf8","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1b55e2e059bd6dde89ea26aa235b823c85a5632b3b1595608d992ddd2d1ad96c","unstructured":"yes"} */ /// The task, in the owner's words.
    pub task: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc9513c727602539ce630a1f0342e0274c4b7834a5419480c1e9e4ce62a41cdc","unstructured":"no"} */ pub status: RunStatus,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_147","chunk_sha256":"5827dea91a71fe98a7aa6911357eefe1adc3dd066a58fb4665ab6af14110dd9c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"49de25798733811e2c7ede9b1d0df8dd09bff80c67ef76fda8c06700e8e56f37","unstructured":"yes"} */ /// What just happened, in one line.
    pub line: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ef27ddd978fa7063b40bfce62ee46d1030117af07da3088d12b4186dbc68eda4","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<HandoffStep>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e805ccd4215bf19a9952ffb945476c1f08cebb1f631005d1e66df34837ee7db","unstructured":"yes"} */ /// What stops the work and what would unblock it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blockers: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"248800cab1a1afc6dd1cc1793e96c9fbb2f61d03143ef066be81833bb13c12ed","unstructured":"yes"} */ /// The question or act that waits on the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_owner: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a96fad35f9d01bb7efd2ff3d0034d7d1951dcb832fe0d9f3c39ea44eea2ee8c","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f440e8d2449b0f337c3ea797df682b9962f839873686db0b9dd642a366851997","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commits: Vec<String>,
}

/// Output for `post`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.livelog.post-receipt@v1"))]
pub struct PostReceipt {
    pub run_id: String,
}

/// Input for `follow`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.livelog.follow-input@v1"))]
pub struct FollowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0372c14badd5bf456b79c5100678a79889f10ef4534d6d60941eb2364b53d3ae","unstructured":"no"} */ /// Entries after this event id. Absent: the newest `limit` entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_event_id: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e5f67da49797e8cda238795246a34f3c324ba389e8acb5b849db709e03c5f591","unstructured":"no"} */ /// Most ledger entries to return. Default 200, clamped to 500.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e18d6cd084f574aab20f4d60eed219693d05ed7d6673d473431bde7cd20cdc92","unstructured":"no"} */ /// Wait up to this many seconds (at most 25) for a new entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_seconds: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"26acc13a3dd202f81a8b964290f26b454071b8d3f74c089e8353babe3451832c","unstructured":"no"} */ /// Also return the runs' handoffs.
    #[serde(default)]
    pub handoffs: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"92038e0127d91d29c0d4800f8e03bc37c9d66314872f530e34dd4667203eced4","unstructured":"no"} */ /// Also return a host procfs reading.
    #[serde(default)]
    pub procfs: bool,
}

/// One ledger record's metadata. Never its payload or state.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.livelog.ledger-entry@v1"))]
pub struct LedgerEntry {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"da7dd8500097534c42cedd3ccc7bd1c6de28a19f375a3b5f37c2a536c8550fc4","unstructured":"no"} */ pub event_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"74ce1027f7f076be5cbed024726b74ea9ef89a70b0e0700300284967ebaf6597","unstructured":"yes"} */ pub event_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_920","chunk_sha256":"b8b21b95b88319948d76d2cd9f9e4053d2e75445cecda2cc35585953dd4512f7","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"8183366b2ed9f913595eb193065d5b7654a1ecb6d8a147e97d7f31d12fb17c27","unstructured":"yes"} */ /// RFC 3339.
    pub timestamp: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"47bea9e3c1a8ee682b73d0b3b7f9198fee2feaf196b0e187ed02dc6ede3e6a4b","unstructured":"yes"} */ pub actor_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cea5cce5aa4eb273eaa651527c9ea57cc5bbbb45427523cf78a0674b8c0b07ab","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1295d213caaaad44763e8165614374b019a639cfcf4f292e0b348739e0dc8c98","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"249a97d850933084446e09adc98ae79f39d290b7781141516659712adf1b7bb2","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7a60d766b2cae304b73af30559046a0a865a312b598c930b436cf798a2130d0b","unstructured":"unresolved"} */ /// The ledger action: attempt, terminal, control, state, ...
    pub kind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92ba85925d174af1dc6666c1cf425e7be0c80f6a00a2f96c89b72bfe42abc452","unstructured":"yes"} */ /// A terminal's code or a control's status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5463e63cf771fc72fb72a344ecf81f3aa1628480b5bffbf45465a5817dda3dc5","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// One post of a run, as its log line.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.livelog.handoff-line@v1"))]
pub struct HandoffLine {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b9adbf395cbddfbfa7625c9a0f332e98ea06a245e5c362184a742ee2e372590b","unstructured":"no"} */ pub event_id: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_130","chunk_sha256":"c39696af61d52f1c1e7bb9590dcfe7dd8ae07c22fb4db3a3a4cde073c646822b","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"9425272a5dba9e389c0fe18f8b9fd24b99321a085568e7af95f03397ad80d65a","unstructured":"unresolved"} */ /// RFC 3339.
    pub timestamp: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb034f463406fd2153263e757f27bd4ca60f0b05e3e6eff299015d90253111e8","unstructured":"no"} */ pub status: RunStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"031a9e1ed2a5d5495905b2607b359e2e64684d43d1728d9be3fb1ba0972fd739","unstructured":"yes"} */ pub line: String,
}

/// One run's current handoff and its log, oldest line first.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.livelog.handoff-run@v1"))]
pub struct HandoffRun {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e1b2cc211f53cec7a233ca8928e0167b05b720c7f3eab23a197b52d6e08dc980","unstructured":"yes"} */ pub run_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_9246b181810edb58191b91f2_structured-v3_15","chunk_sha256":"5f570ba5d8a40f4eb5a9248d7cf216236ef1397ec519cd2186b0824f42f17756","source_sha256":"b67744cc1a8cb1fe43e0af85b9c0c79494f59f8ce7468739eb5b2a05cda5f388","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/src/metaschema/oscal_assessment-common_metaschema.xml","version_id":"ver_9246b181810edb58191b91f2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"8f813fc9898996940a881eeebbc83ad2b901bcd2bcba7996db5719affb54fdb4","unstructured":"yes"} */ /// The identity that posted it.
    pub actor_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5402ed385508af5e6a5f7039c6acb2d69596f6c04a25280b6eb073199b26e6eb","unstructured":"no"} */ pub event_id: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d004ca3ab737e12c6b84fbf59459877c639b6378213d24f6f6f41355356c988f","unstructured":"unresolved"} */ /// RFC 3339.
    pub updated_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"117384721f4e0bb00a62c3feffa793ce3813059c2c9eb7f4ab947819710ff0fc","unstructured":"yes"} */ pub handoff: HandoffPost,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"806423884f2af5d1fe9b4f824b738fe764a1aac99eca09c322dda020714cb20d","unstructured":"yes"} */ pub lines: Vec<HandoffLine>,
}

/// Output for `follow`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.livelog.follow-output@v1"))]
pub struct FollowOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_906","chunk_sha256":"a1a71f88ea739a3807e981de839791237d6d34bea526a353fcf01e9e82dbe0c4","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c7cd0019e3ae70f9f0d2b2f06ef9449deae1b8b02f56582061360bd94c9df4e9","unstructured":"yes"} */ /// Ledger entries, oldest first. `follow` calls themselves are left out.
    pub entries: Vec<LedgerEntry>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97a58b96f8073fc6ecebd59fd4e2f63d4e93d6d531d5bc01e9c07e17d852c5a9","unstructured":"no"} */ /// The ledger's durable tip; pass it as `after_event_id` next.
    pub tip_event_id: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e46062fff1594854303842f7ed41177c8fefeca5bd1d8f528f4b95afd75a39f4","unstructured":"no"} */ /// True when entries after `after_event_id` were left out by `limit`.
    pub truncated: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af8234d3107987de44ad99499b08ecca54760c3b7ea2e81faa9559ad6b7fa354","unstructured":"yes"} */ /// Present when asked: runs, newest first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoffs: Option<Vec<HandoffRun>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1fccc62e2d942f873da3c572bfc5c851840f8fa2119bf7bbc73293b6de83ba7b","unstructured":"yes"} */ /// Present when asked: load, memory and processes, as the procfs plugin
    /// reports them. Live only, never on the ledger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procfs: Option<serde_json::Value>,
}

/// Livelog plugin state: the caller's latest post.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.livelog.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct LivelogState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3cccca62648d8ea3b3dc1fe2c0ec82e5a4b330d4cd4b9483ad0197c4de781460","unstructured":"unresolved"} */ /// Always `active`.
    #[schemars(extend("x-oscal-subid" = "obs.software.livelog.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"634c9590e3865a8fd5fd4595c76c330652cd1552404ff03cb261d6bdf83dcc98","unstructured":"yes"} */ /// This caller's latest handoff post. Every post stays on the ledger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.software.livelog.handoff@v1"))]
    pub handoff: Option<HandoffPost>,
}

pub struct LivelogPlugin;

impl Default for LivelogPlugin {
    fn default() -> Self {
        Self
    }
}

impl LivelogPlugin {
    pub fn new() -> Self {
        Self
    }

    pub fn read_live(&self) -> LivelogState {
        LivelogState {
            status: "active".into(),
            handoff: None,
        }
    }
}

#[async_trait]
impl StatePlugin for LivelogPlugin {
    fn name(&self) -> &str {
        "livelog"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(livelog_schema())
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let actions = if current == desired {
            vec![StateAction::NoOp {
                resource: "livelog".to_string(),
            }]
        } else {
            vec![StateAction::Modify {
                resource: "livelog".to_string(),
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
        anyhow::bail!("livelog state changes only through its post method")
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let current = simd_json::serde::to_owned_value(self.read_live())?;
        Ok(&current == desired)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("the livelog is the ledger; it has no checkpoints of its own")
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        let _ = checkpoint;
        anyhow::bail!("the livelog is append-only on the ledger")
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

pub(crate) fn livelog_schema() -> PluginSchema {
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    let root = serde_json::to_value(schemars::schema_for!(LivelogState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "livelog",
        "1.0.0",
        "Live log of the Snowball ledger: agents' handoffs as they work, every ledger entry, and host procfs readings",
        &root,
    );
    schema.methods.insert(
        "post".to_string(),
        method_decl_from_schemars_with_output::<HandoffPost, PostReceipt>(
            "post",
            SideEffect::Mutation,
            false,
            LIVELOG_POST_CAPABILITY,
            "mut.service.livelog.handoff.post@v1",
        ),
    );
    schema.methods.insert(
        "follow".to_string(),
        method_decl_from_schemars_with_output::<FollowInput, FollowOutput>(
            "follow",
            SideEffect::Read,
            true,
            LIVELOG_READ_CAPABILITY,
            "obs.service.livelog.follow@v1",
        ),
    );
    schema.capabilities.insert(
        LIVELOG_POST_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: LIVELOG_POST_CAPABILITY.to_string(),
            description: "Grants: post. Puts the caller's own handoff (status, steps, blockers, what waits on the owner, next step, commits and one log line) on the ledger.".to_string(),
        },
    );
    schema.capabilities.insert(
        LIVELOG_READ_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: LIVELOG_READ_CAPABILITY.to_string(),
            description: "Grants: follow. Streams every identity's ledger entry metadata and handoffs, and host procfs readings. Owner only.".to_string(),
        },
    );
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new("livelog", |_ctx| std::sync::Arc::new(LivelogPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follow_output_conforms_to_its_declared_contract() {
        let post = HandoffPost {
            run_id: "run-1".into(),
            agent: "agent".into(),
            task: "task".into(),
            status: RunStatus::Working,
            line: "built".into(),
            steps: vec![HandoffStep { state: StepState::Done, text: "build: ok".into() }],
            blockers: None,
            needs_owner: Some("release?".into()),
            next: None,
            commits: vec!["abc".into()],
        };
        let output = FollowOutput {
            entries: vec![LedgerEntry {
                event_id: 2,
                event_hash: "h".into(),
                timestamp: "2026-12-23T00:00:00Z".into(),
                actor_id: "a".into(),
                session_id: None,
                plugin_id: "livelog".into(),
                method: Some("post".into()),
                kind: "terminal".into(),
                status: Some("completed".into()),
                operation_id: Some("o".into()),
            }],
            tip_event_id: 2,
            truncated: false,
            handoffs: Some(vec![HandoffRun {
                run_id: "run-1".into(),
                actor_id: "a".into(),
                event_id: 2,
                updated_at: "2026-12-23T00:00:00Z".into(),
                handoff: post,
                lines: vec![HandoffLine {
                    event_id: 2,
                    timestamp: "2026-12-23T00:00:00Z".into(),
                    status: RunStatus::Working,
                    line: "built".into(),
                }],
            }]),
            procfs: Some(serde_json::json!({"loadavg": {"one": 0.1}})),
        };
        let schema = livelog_schema();
        let returns = schema.methods["follow"].returns.as_ref().expect("contract");
        let validator = jsonschema::Validator::new(&serde_json::to_value(returns).unwrap()).unwrap();
        let value = serde_json::to_value(output).unwrap();
        let errors: Vec<String> = validator.iter_errors(&value).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "livelog",
        contract_sha256: "8988fa405116760406dc36968088cb9ffacf2a29c0866f735d731d0028ad7b4a",
        annotations_json: r####"{
"group#a974251d363c7113d7353646b1171a5e69247513879b11a29dcb45d53498c1e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a974251d363c7113d7353646b1171a5e69247513879b11a29dcb45d53498c1e3","unstructured":"unresolved","targets":["method_input:post#/methods/post/args/$defs/HandoffStep/properties/state","method_result:follow#/methods/follow/returns/$defs/HandoffStep/properties/state"]},
"group#e39496368435ad7e3f1a72bfeff0cdfff4b6329c9336564a3126113132302f73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"e39496368435ad7e3f1a72bfeff0cdfff4b6329c9336564a3126113132302f73","unstructured":"yes","targets":["method_input:post#/methods/post/args/$defs/HandoffStep/properties/text","method_result:follow#/methods/follow/returns/$defs/HandoffStep/properties/text","state#/fields/handoff/field_type/object/steps/field_type/array/object/text"]},
"group#6c9ff2693dcf4fce4b61c16bfe79915678325e2d62095d5e494687db23ff3a1f":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_131","chunk_sha256":"444b6871acfe5027f0de0f0fb27720ff54eddb5710047d3009fa484e25c9722a","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6c9ff2693dcf4fce4b61c16bfe79915678325e2d62095d5e494687db23ff3a1f","unstructured":"yes","targets":["method_input:post#/methods/post/args/properties/run_id","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/run_id","state#/fields/handoff/field_type/object/run_id"]},
"group#274705ac1803fadffd9bda2ef7658b018e92f1b1351f55d56c52f598d69a76c4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"274705ac1803fadffd9bda2ef7658b018e92f1b1351f55d56c52f598d69a76c4","unstructured":"yes","targets":["method_input:post#/methods/post/args/properties/agent","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/agent","state#/fields/handoff/field_type/object/agent"]},
"group#1b55e2e059bd6dde89ea26aa235b823c85a5632b3b1595608d992ddd2d1ad96c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_351","chunk_sha256":"6b8e214800f4dab62d3dc06eef48c1835045a2b1160c69aa9a7224462708aaf8","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1b55e2e059bd6dde89ea26aa235b823c85a5632b3b1595608d992ddd2d1ad96c","unstructured":"yes","targets":["method_input:post#/methods/post/args/properties/task","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/task","state#/fields/handoff/field_type/object/task"]},
"group#bc9513c727602539ce630a1f0342e0274c4b7834a5419480c1e9e4ce62a41cdc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc9513c727602539ce630a1f0342e0274c4b7834a5419480c1e9e4ce62a41cdc","unstructured":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/status"]},
"group#49de25798733811e2c7ede9b1d0df8dd09bff80c67ef76fda8c06700e8e56f37":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_147","chunk_sha256":"5827dea91a71fe98a7aa6911357eefe1adc3dd066a58fb4665ab6af14110dd9c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"49de25798733811e2c7ede9b1d0df8dd09bff80c67ef76fda8c06700e8e56f37","unstructured":"yes","targets":["method_input:post#/methods/post/args/properties/line","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/line","state#/fields/handoff/field_type/object/line"]},
"group#ef27ddd978fa7063b40bfce62ee46d1030117af07da3088d12b4186dbc68eda4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ef27ddd978fa7063b40bfce62ee46d1030117af07da3088d12b4186dbc68eda4","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/steps"]},
"group#5e805ccd4215bf19a9952ffb945476c1f08cebb1f631005d1e66df34837ee7db":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e805ccd4215bf19a9952ffb945476c1f08cebb1f631005d1e66df34837ee7db","unstructured":"yes","targets":["method_input:post#/methods/post/args/properties/blockers","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/blockers","state#/fields/handoff/field_type/object/blockers"]},
"group#248800cab1a1afc6dd1cc1793e96c9fbb2f61d03143ef066be81833bb13c12ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"248800cab1a1afc6dd1cc1793e96c9fbb2f61d03143ef066be81833bb13c12ed","unstructured":"yes","targets":["method_input:post#/methods/post/args/properties/needs_owner","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/needs_owner","state#/fields/handoff/field_type/object/needs_owner"]},
"group#1a96fad35f9d01bb7efd2ff3d0034d7d1951dcb832fe0d9f3c39ea44eea2ee8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a96fad35f9d01bb7efd2ff3d0034d7d1951dcb832fe0d9f3c39ea44eea2ee8c","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/next"]},
"group#f440e8d2449b0f337c3ea797df682b9962f839873686db0b9dd642a366851997":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f440e8d2449b0f337c3ea797df682b9962f839873686db0b9dd642a366851997","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/commits"]},
"group#0372c14badd5bf456b79c5100678a79889f10ef4534d6d60941eb2364b53d3ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0372c14badd5bf456b79c5100678a79889f10ef4534d6d60941eb2364b53d3ae","unstructured":"no","targets":["method_input:follow#/methods/follow/args/properties/after_event_id"]},
"group#e5f67da49797e8cda238795246a34f3c324ba389e8acb5b849db709e03c5f591":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e5f67da49797e8cda238795246a34f3c324ba389e8acb5b849db709e03c5f591","unstructured":"no","targets":["method_input:follow#/methods/follow/args/properties/limit"]},
"group#e18d6cd084f574aab20f4d60eed219693d05ed7d6673d473431bde7cd20cdc92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e18d6cd084f574aab20f4d60eed219693d05ed7d6673d473431bde7cd20cdc92","unstructured":"no","targets":["method_input:follow#/methods/follow/args/properties/wait_seconds"]},
"group#26acc13a3dd202f81a8b964290f26b454071b8d3f74c089e8353babe3451832c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"26acc13a3dd202f81a8b964290f26b454071b8d3f74c089e8353babe3451832c","unstructured":"no","targets":["method_input:follow#/methods/follow/args/properties/handoffs"]},
"group#92038e0127d91d29c0d4800f8e03bc37c9d66314872f530e34dd4667203eced4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"92038e0127d91d29c0d4800f8e03bc37c9d66314872f530e34dd4667203eced4","unstructured":"no","targets":["method_input:follow#/methods/follow/args/properties/procfs"]},
"group#da7dd8500097534c42cedd3ccc7bd1c6de28a19f375a3b5f37c2a536c8550fc4":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"da7dd8500097534c42cedd3ccc7bd1c6de28a19f375a3b5f37c2a536c8550fc4","unstructured":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/event_id"]},
"group#74ce1027f7f076be5cbed024726b74ea9ef89a70b0e0700300284967ebaf6597":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"74ce1027f7f076be5cbed024726b74ea9ef89a70b0e0700300284967ebaf6597","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/event_hash"]},
"group#8183366b2ed9f913595eb193065d5b7654a1ecb6d8a147e97d7f31d12fb17c27":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_920","chunk_sha256":"b8b21b95b88319948d76d2cd9f9e4053d2e75445cecda2cc35585953dd4512f7","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"8183366b2ed9f913595eb193065d5b7654a1ecb6d8a147e97d7f31d12fb17c27","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/timestamp"]},
"group#47bea9e3c1a8ee682b73d0b3b7f9198fee2feaf196b0e187ed02dc6ede3e6a4b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"47bea9e3c1a8ee682b73d0b3b7f9198fee2feaf196b0e187ed02dc6ede3e6a4b","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/actor_id"]},
"group#cea5cce5aa4eb273eaa651527c9ea57cc5bbbb45427523cf78a0674b8c0b07ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cea5cce5aa4eb273eaa651527c9ea57cc5bbbb45427523cf78a0674b8c0b07ab","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/session_id"]},
"group#1295d213caaaad44763e8165614374b019a639cfcf4f292e0b348739e0dc8c98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1295d213caaaad44763e8165614374b019a639cfcf4f292e0b348739e0dc8c98","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/plugin_id"]},
"group#249a97d850933084446e09adc98ae79f39d290b7781141516659712adf1b7bb2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"249a97d850933084446e09adc98ae79f39d290b7781141516659712adf1b7bb2","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/method"]},
"group#7a60d766b2cae304b73af30559046a0a865a312b598c930b436cf798a2130d0b":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7a60d766b2cae304b73af30559046a0a865a312b598c930b436cf798a2130d0b","unstructured":"unresolved","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/kind"]},
"group#92ba85925d174af1dc6666c1cf425e7be0c80f6a00a2f96c89b72bfe42abc452":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92ba85925d174af1dc6666c1cf425e7be0c80f6a00a2f96c89b72bfe42abc452","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/status"]},
"group#5463e63cf771fc72fb72a344ecf81f3aa1628480b5bffbf45465a5817dda3dc5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5463e63cf771fc72fb72a344ecf81f3aa1628480b5bffbf45465a5817dda3dc5","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/operation_id"]},
"group#b9adbf395cbddfbfa7625c9a0f332e98ea06a245e5c362184a742ee2e372590b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b9adbf395cbddfbfa7625c9a0f332e98ea06a245e5c362184a742ee2e372590b","unstructured":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine/properties/event_id"]},
"group#9425272a5dba9e389c0fe18f8b9fd24b99321a085568e7af95f03397ad80d65a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_130","chunk_sha256":"c39696af61d52f1c1e7bb9590dcfe7dd8ae07c22fb4db3a3a4cde073c646822b","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"9425272a5dba9e389c0fe18f8b9fd24b99321a085568e7af95f03397ad80d65a","unstructured":"unresolved","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine/properties/timestamp"]},
"group#fb034f463406fd2153263e757f27bd4ca60f0b05e3e6eff299015d90253111e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb034f463406fd2153263e757f27bd4ca60f0b05e3e6eff299015d90253111e8","unstructured":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine/properties/status"]},
"group#031a9e1ed2a5d5495905b2607b359e2e64684d43d1728d9be3fb1ba0972fd739":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"031a9e1ed2a5d5495905b2607b359e2e64684d43d1728d9be3fb1ba0972fd739","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine/properties/line"]},
"group#e1b2cc211f53cec7a233ca8928e0167b05b720c7f3eab23a197b52d6e08dc980":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e1b2cc211f53cec7a233ca8928e0167b05b720c7f3eab23a197b52d6e08dc980","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/run_id"]},
"group#8f813fc9898996940a881eeebbc83ad2b901bcd2bcba7996db5719affb54fdb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_9246b181810edb58191b91f2_structured-v3_15","chunk_sha256":"5f570ba5d8a40f4eb5a9248d7cf216236ef1397ec519cd2186b0824f42f17756","source_sha256":"b67744cc1a8cb1fe43e0af85b9c0c79494f59f8ce7468739eb5b2a05cda5f388","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/src/metaschema/oscal_assessment-common_metaschema.xml","version_id":"ver_9246b181810edb58191b91f2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"8f813fc9898996940a881eeebbc83ad2b901bcd2bcba7996db5719affb54fdb4","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/actor_id"]},
"group#5402ed385508af5e6a5f7039c6acb2d69596f6c04a25280b6eb073199b26e6eb":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5402ed385508af5e6a5f7039c6acb2d69596f6c04a25280b6eb073199b26e6eb","unstructured":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/event_id"]},
"group#d004ca3ab737e12c6b84fbf59459877c639b6378213d24f6f6f41355356c988f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d004ca3ab737e12c6b84fbf59459877c639b6378213d24f6f6f41355356c988f","unstructured":"unresolved","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/updated_at"]},
"group#117384721f4e0bb00a62c3feffa793ce3813059c2c9eb7f4ab947819710ff0fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"117384721f4e0bb00a62c3feffa793ce3813059c2c9eb7f4ab947819710ff0fc","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/handoff"]},
"group#806423884f2af5d1fe9b4f824b738fe764a1aac99eca09c322dda020714cb20d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"806423884f2af5d1fe9b4f824b738fe764a1aac99eca09c322dda020714cb20d","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/lines"]},
"group#c7cd0019e3ae70f9f0d2b2f06ef9449deae1b8b02f56582061360bd94c9df4e9":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_906","chunk_sha256":"a1a71f88ea739a3807e981de839791237d6d34bea526a353fcf01e9e82dbe0c4","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c7cd0019e3ae70f9f0d2b2f06ef9449deae1b8b02f56582061360bd94c9df4e9","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/properties/entries"]},
"group#97a58b96f8073fc6ecebd59fd4e2f63d4e93d6d531d5bc01e9c07e17d852c5a9":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97a58b96f8073fc6ecebd59fd4e2f63d4e93d6d531d5bc01e9c07e17d852c5a9","unstructured":"no","targets":["method_result:follow#/methods/follow/returns/properties/tip_event_id"]},
"group#e46062fff1594854303842f7ed41177c8fefeca5bd1d8f528f4b95afd75a39f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e46062fff1594854303842f7ed41177c8fefeca5bd1d8f528f4b95afd75a39f4","unstructured":"no","targets":["method_result:follow#/methods/follow/returns/properties/truncated"]},
"group#af8234d3107987de44ad99499b08ecca54760c3b7ea2e81faa9559ad6b7fa354":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af8234d3107987de44ad99499b08ecca54760c3b7ea2e81faa9559ad6b7fa354","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/properties/handoffs"]},
"group#1fccc62e2d942f873da3c572bfc5c851840f8fa2119bf7bbc73293b6de83ba7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1fccc62e2d942f873da3c572bfc5c851840f8fa2119bf7bbc73293b6de83ba7b","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/properties/procfs"]},
"group#3cccca62648d8ea3b3dc1fe2c0ec82e5a4b330d4cd4b9483ad0197c4de781460":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3cccca62648d8ea3b3dc1fe2c0ec82e5a4b330d4cd4b9483ad0197c4de781460","unstructured":"unresolved","targets":["state#/fields/status"]},
"group#634c9590e3865a8fd5fd4595c76c330652cd1552404ff03cb261d6bdf83dcc98":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"634c9590e3865a8fd5fd4595c76c330652cd1552404ff03cb261d6bdf83dcc98","unstructured":"yes","targets":["state#/fields/handoff"]},
"group#1e4d01f0d14fe3ee00f707d183efbe08291d5cb8108671f5295c59603f71db47":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e4d01f0d14fe3ee00f707d183efbe08291d5cb8108671f5295c59603f71db47","unstructured":"yes","targets":["state#/fields/handoff/field_type/object/commits"]},
"group#5353c623c19874b56d0f45899c71c72a714429f7ec02c5762dceb6d72d2c8f49":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5353c623c19874b56d0f45899c71c72a714429f7ec02c5762dceb6d72d2c8f49","unstructured":"yes","targets":["state#/fields/handoff/field_type/object/commits/field_type/array"]},
"group#b949c3d32b7c631b6f728dc25dfd259684324d527ca6fd440afa52854cf0e21a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b949c3d32b7c631b6f728dc25dfd259684324d527ca6fd440afa52854cf0e21a","unstructured":"yes","targets":["state#/fields/handoff/field_type/object/next"]},
"group#1f4c98c83a5b12fbb497a67e0f3dda2a0e7b5c3e945073da65fd74139a18d821":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_26","chunk_sha256":"feaa2d349be56b7d47d7886b4482d2a9aa320e0d614ea1c8d8b6e4cc684b2bec","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1f4c98c83a5b12fbb497a67e0f3dda2a0e7b5c3e945073da65fd74139a18d821","unstructured":"no","targets":["state#/fields/handoff/field_type/object/status"]},
"group#a2c06bc0dda6f480b435441236828a792464629dceaab9feab5a80e7ac365c82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a2c06bc0dda6f480b435441236828a792464629dceaab9feab5a80e7ac365c82","unstructured":"unresolved","targets":["state#/fields/handoff/field_type/object/steps"]},
"group#4c99b61ff832b2c0c53fc3cc78c8cc44cfaa0f4e3518b3877fad4bcf9cfe1505":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c99b61ff832b2c0c53fc3cc78c8cc44cfaa0f4e3518b3877fad4bcf9cfe1505","unstructured":"yes","targets":["state#/fields/handoff/field_type/object/steps/field_type/array"]},
"group#dd8ab2dacd2f617c8ce8e09a09c398a85f8351a51779f633ee61f36bfe6ce035":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"dd8ab2dacd2f617c8ce8e09a09c398a85f8351a51779f633ee61f36bfe6ce035","unstructured":"no","targets":["state#/fields/handoff/field_type/object/steps/field_type/array/object/state"]},
"group#f723f7ea1247611dfe84a8a8c0bafa5941b75fb362d4de970a4d9e3bc1dd8b66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f723f7ea1247611dfe84a8a8c0bafa5941b75fb362d4de970a4d9e3bc1dd8b66","unstructured":"unresolved","targets":["method_input:follow#/methods/follow/args"]},
"group#afec28b35c7040dd3e1e38879052d04bc8eb58ce31531a08da43a16d58f2966c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"afec28b35c7040dd3e1e38879052d04bc8eb58ce31531a08da43a16d58f2966c","unstructured":"no","targets":["method_input:follow#/methods/follow/args/additionalProperties"]},
"group#d412ab20d22d6ccf592bd1a9045d171ab44e5baa54a10bdfe6c323044b2deca4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d412ab20d22d6ccf592bd1a9045d171ab44e5baa54a10bdfe6c323044b2deca4","unstructured":"unresolved","targets":["method_result:follow#/methods/follow/returns"]},
"group#72607ad7c2933ada73a42881140490feee357a9209a1efac3315b725420d2cc3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"72607ad7c2933ada73a42881140490feee357a9209a1efac3315b725420d2cc3","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine"]},
"group#2d6dcb821d52a06524ad6eb00c0771931e704504a7d007fe70dbdabeac908d99":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d6dcb821d52a06524ad6eb00c0771931e704504a7d007fe70dbdabeac908d99","unstructured":"unresolved","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost"]},
"group#42d1c0d7d45adfefe564cc514d1801148d86eb9fa9d9d2d1236c1fbf80f3102d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"42d1c0d7d45adfefe564cc514d1801148d86eb9fa9d9d2d1236c1fbf80f3102d","unstructured":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/additionalProperties"]},
"group#1b9bc355d5f63b3120be4d6095b63a27e2dce6e0cc95a16f3af7b9593d95e2cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b9bc355d5f63b3120be4d6095b63a27e2dce6e0cc95a16f3af7b9593d95e2cf","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/commits/items"]},
"group#6bf49b90503902a52d1d1eb0f437f53903b9b379c64e33bcc0163a7659f17af0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6bf49b90503902a52d1d1eb0f437f53903b9b379c64e33bcc0163a7659f17af0","unstructured":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/steps/items"]},
"group#7a9d3b07c6c9f217e910d4fc94fe7c9913788e9a6e35084b2201c660f62468a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a9d3b07c6c9f217e910d4fc94fe7c9913788e9a6e35084b2201c660f62468a5","unstructured":"unresolved","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun"]},
"group#970e3366779f1181f7c9d3887ae1ed6ed9ac244fce237f32bb5baa81c2e7cd4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"970e3366779f1181f7c9d3887ae1ed6ed9ac244fce237f32bb5baa81c2e7cd4e","unstructured":"yes","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/lines/items"]},
"group#f1d9ffab54fc0d38b3ffecef0c71d902ff0a584757b0ef9c32b156e788bb0e4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f1d9ffab54fc0d38b3ffecef0c71d902ff0a584757b0ef9c32b156e788bb0e4e","unstructured":"unresolved","targets":["method_input:post#/methods/post/args/$defs/HandoffStep","method_result:follow#/methods/follow/returns/$defs/HandoffStep"]},
"group#39b50b2c1155975c04acf307737a3d0ae5456d8caa20146ffb23a61b578143c8":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_1","chunk_sha256":"e1e3084e997b947ce975479c0c79c9c649f51a804a4b1fc198c5c1c79fcb183b","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"39b50b2c1155975c04acf307737a3d0ae5456d8caa20146ffb23a61b578143c8","unstructured":"no","targets":["method_input:post#/methods/post/args/$defs/HandoffStep/additionalProperties","method_result:follow#/methods/follow/returns/$defs/HandoffStep/additionalProperties"]},
"group#74dd6e83a04da91f7142a5d0d3e51bef75d236e85adac1861137656566a0baec":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_132","chunk_sha256":"20802c8df85e593350b84ec94c0a1f3e44cc410d44dd855159923a90d6e2a207","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"74dd6e83a04da91f7142a5d0d3e51bef75d236e85adac1861137656566a0baec","unstructured":"unresolved","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry"]},
"group#953de24f6d9c0036e2bdbbd8445f92b715632cbe9f089a3caaa1186218b34843":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"953de24f6d9c0036e2bdbbd8445f92b715632cbe9f089a3caaa1186218b34843","unstructured":"no","targets":["method_input:post#/methods/post/args/$defs/RunStatus","method_result:follow#/methods/follow/returns/$defs/RunStatus"]},
"group#05d32e0707c3ad967229c8f995c9b01e120d282fc5d6580ff8192969647e57cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"05d32e0707c3ad967229c8f995c9b01e120d282fc5d6580ff8192969647e57cb","unstructured":"no","targets":["method_input:post#/methods/post/args/$defs/StepState","method_result:follow#/methods/follow/returns/$defs/StepState"]},
"group#86cce0a4e87fdc90fe78b0937d0dca675316ac1a8252052f1c41faf6204d9f14":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_465","chunk_sha256":"a15ba5a1f561b94fe05e3adcc71852d82e3101010aada071c6eadbd6f2585a4b","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"86cce0a4e87fdc90fe78b0937d0dca675316ac1a8252052f1c41faf6204d9f14","unstructured":"unresolved","targets":["method_result:follow#/methods/follow/returns/properties/entries/items"]},
"group#fd98bd17260be6ee5bf65ce83fafcde56e712a04da67f504a8524e1d3153f94e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd98bd17260be6ee5bf65ce83fafcde56e712a04da67f504a8524e1d3153f94e","unstructured":"unresolved","targets":["method_result:follow#/methods/follow/returns/properties/handoffs/items"]},
"group#6cfd6d12735fa8e9a9062c30eae6b5f9bc1c383d6f4dd13dc57eb5d3e4c6994b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6cfd6d12735fa8e9a9062c30eae6b5f9bc1c383d6f4dd13dc57eb5d3e4c6994b","unstructured":"unresolved","targets":["method_input:post#/methods/post/args"]},
"group#343bc5fd1e44862768263565ed620efa769977f866547db2196656186ddf2850":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"343bc5fd1e44862768263565ed620efa769977f866547db2196656186ddf2850","unstructured":"no","targets":["method_input:post#/methods/post/args/additionalProperties"]},
"group#35df6ff76d515aefd0d2f5842d18cb28d1903eeb39aac1b3b76485545d6aadbf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35df6ff76d515aefd0d2f5842d18cb28d1903eeb39aac1b3b76485545d6aadbf","unstructured":"yes","targets":["method_input:post#/methods/post/args/properties/commits"]},
"group#1d1c5465ab10641416cb7cac0284a02faf2c83f394ba5e916eec6b96a963dd08":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d1c5465ab10641416cb7cac0284a02faf2c83f394ba5e916eec6b96a963dd08","unstructured":"yes","targets":["method_input:post#/methods/post/args/properties/commits/items"]},
"group#7af9dacdc3478975cb482e469889bd2512618b2d438407cedf665388fc3d3fc8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7af9dacdc3478975cb482e469889bd2512618b2d438407cedf665388fc3d3fc8","unstructured":"yes","targets":["method_input:post#/methods/post/args/properties/next"]},
"group#2df69ce5d7f3273c86c3bd2a445d1fa5002bae4309556122e93a2f66e0482257":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2df69ce5d7f3273c86c3bd2a445d1fa5002bae4309556122e93a2f66e0482257","unstructured":"no","targets":["method_input:post#/methods/post/args/properties/status"]},
"group#e5931bed3ebc9221a9a2d8965eb185e2b1b4b67d447defe92be2709e1d2a52cd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e5931bed3ebc9221a9a2d8965eb185e2b1b4b67d447defe92be2709e1d2a52cd","unstructured":"unresolved","targets":["method_input:post#/methods/post/args/properties/steps"]},
"group#05b10251b55e7ccb032a451a02e7bf28642749e12b2a2aa59c90be2ef330f7a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05b10251b55e7ccb032a451a02e7bf28642749e12b2a2aa59c90be2ef330f7a8","unstructured":"unresolved","targets":["method_input:post#/methods/post/args/properties/steps/items"]},
"group#cee29078d3545ab8d4aa9d6a3fa396e4ef90455d47a55893a04638bc037e7f46":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cee29078d3545ab8d4aa9d6a3fa396e4ef90455d47a55893a04638bc037e7f46","unstructured":"yes","targets":["method_result:post#/methods/post/returns"]},
"group#56651e004c69f26c13facde779da6a6f3e07fb0439f14c37baa105eee5f38241":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"56651e004c69f26c13facde779da6a6f3e07fb0439f14c37baa105eee5f38241","unstructured":"yes","targets":["method_result:post#/methods/post/returns/properties/run_id"]}
}"####,
    }
}
// End source-owned Jev field context.
