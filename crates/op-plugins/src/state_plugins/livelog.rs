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
    pub state: StepState,
    /// The step, and after a colon what came of it.
    pub text: String,
}

/// Input for `post` — the run's handoff as it stands now, with one log line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.service.livelog.post@v1"))]
pub struct HandoffPost {
    /// The agent run; its sealed report carries the same id.
    pub run_id: String,
    /// Agent and model doing the work.
    pub agent: String,
    /// The task, in the owner's words.
    pub task: String,
    pub status: RunStatus,
    /// What just happened, in one line.
    pub line: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<HandoffStep>,
    /// What stops the work and what would unblock it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blockers: Option<String>,
    /// The question or act that waits on the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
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
    /// Entries after this event id. Absent: the newest `limit` entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_event_id: Option<u64>,
    /// Most ledger entries to return. Default 200, clamped to 500.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Wait up to this many seconds (at most 25) for a new entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_seconds: Option<u32>,
    /// Also return the runs' handoffs.
    #[serde(default)]
    pub handoffs: bool,
    /// Also return a host procfs reading.
    #[serde(default)]
    pub procfs: bool,
}

/// One ledger record's metadata. Never its payload or state.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.livelog.ledger-entry@v1"))]
pub struct LedgerEntry {
    pub event_id: u64,
    pub event_hash: String,
    /// RFC 3339.
    pub timestamp: String,
    pub actor_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub plugin_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// The ledger action: attempt, terminal, control, state, ...
    pub kind: String,
    /// A terminal's code or a control's status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// One post of a run, as its log line.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.livelog.handoff-line@v1"))]
pub struct HandoffLine {
    pub event_id: u64,
    /// RFC 3339.
    pub timestamp: String,
    pub status: RunStatus,
    pub line: String,
}

/// One run's current handoff and its log, oldest line first.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.livelog.handoff-run@v1"))]
pub struct HandoffRun {
    pub run_id: String,
    /// The identity that posted it.
    pub actor_id: String,
    pub event_id: u64,
    /// RFC 3339.
    pub updated_at: String,
    pub handoff: HandoffPost,
    pub lines: Vec<HandoffLine>,
}

/// Output for `follow`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.livelog.follow-output@v1"))]
pub struct FollowOutput {
    /// Ledger entries, oldest first. `follow` calls themselves are left out.
    pub entries: Vec<LedgerEntry>,
    /// The ledger's durable tip; pass it as `after_event_id` next.
    pub tip_event_id: u64,
    /// True when entries after `after_event_id` were left out by `limit`.
    pub truncated: bool,
    /// Present when asked: runs, newest first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoffs: Option<Vec<HandoffRun>>,
    /// Present when asked: load, memory and processes, as the procfs plugin
    /// reports them. Live only, never on the ledger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procfs: Option<serde_json::Value>,
}

/// Livelog plugin state: the caller's latest post.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.livelog.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct LivelogState {
    /// Always `active`.
    #[schemars(extend("x-oscal-subid" = "obs.software.livelog.status@v1"))]
    pub status: String,
    /// This caller's latest handoff post. Every post stays on the ledger.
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
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","enumerations_sets_choice","quantities","devops_cloud_sre","temporal_date_time","observability_audit_governance","text_markup_structured_content","coding_vcs_software_architecture","workflow_distributed_systems_orchestration"],"types":["limit","duration","state","agent_ref","explanation","git_oid","log_message","cursor","workflow_run_id","timestamp","actor_ref","record_ref","chain_link","enum","method_ref","plugin_ref","session_ref"],"restricted_reasons":["recorded_content","personal"],"labels":[
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:follow#/methods/follow/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:follow#/methods/follow/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:follow#/methods/follow/args/properties/after_event_id"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:follow#/methods/follow/args/properties/handoffs"]},
{"run":0,"category":2,"type":[0,700],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:follow#/methods/follow/args/properties/limit"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:follow#/methods/follow/args/properties/procfs"]},
{"run":0,"category":4,"type":[1,820],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:follow#/methods/follow/args/properties/wait_seconds"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:post#/methods/post/args"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:post#/methods/post/args/$defs/HandoffStep","method_result:follow#/methods/follow/returns/$defs/HandoffStep"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:post#/methods/post/args/$defs/HandoffStep/additionalProperties","method_result:follow#/methods/follow/returns/$defs/HandoffStep/additionalProperties"]},
{"run":0,"category":1,"type":[2,800],"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:post#/methods/post/args/$defs/HandoffStep/properties/state","method_result:follow#/methods/follow/returns/$defs/HandoffStep/properties/state"]},
{"run":0,"category":5,"secret":["no",100,"panel"],"personal":["no",60,"panel"],"restricted":"unresolved","targets":["method_input:post#/methods/post/args/$defs/HandoffStep/properties/text","method_result:follow#/methods/follow/returns/$defs/HandoffStep/properties/text","state#/fields/handoff/field_type/object/steps/field_type/array/object/text"]},
{"run":0,"category":1,"type":[2,730],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:post#/methods/post/args/$defs/RunStatus","method_result:follow#/methods/follow/returns/$defs/RunStatus"]},
{"run":0,"category":1,"type":[2,830],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:post#/methods/post/args/$defs/StepState","method_result:follow#/methods/follow/returns/$defs/StepState"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:post#/methods/post/args/additionalProperties"]},
{"run":0,"category":0,"type":[3,940],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:post#/methods/post/args/properties/agent","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/agent","state#/fields/handoff/field_type/object/agent"]},
{"run":0,"category":6,"type":[4,980],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:post#/methods/post/args/properties/blockers","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/blockers","state#/fields/handoff/field_type/object/blockers"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",210,"contents"],"restricted":"unresolved","targets":["method_input:post#/methods/post/args/properties/commits"]},
{"run":0,"category":7,"type":[5,850],"secret":["no",20,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:post#/methods/post/args/properties/commits/items"]},
{"run":0,"category":5,"type":[6,860],"secret":["no",30,"model"],"personal":["no",60,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:post#/methods/post/args/properties/line","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/line","state#/fields/handoff/field_type/object/line"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:post#/methods/post/args/properties/needs_owner","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/needs_owner","state#/fields/handoff/field_type/object/needs_owner"]},
{"run":0,"category":0,"type":[7,870],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:post#/methods/post/args/properties/next"]},
{"run":0,"category":8,"type":[8,880],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:post#/methods/post/args/properties/run_id","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/run_id","state#/fields/handoff/field_type/object/run_id"]},
{"run":0,"category":1,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:post#/methods/post/args/properties/status"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:post#/methods/post/args/properties/steps"]},
{"run":0,"secret":["unresolved",110,"contents"],"personal":["unresolved",140,"contents"],"restricted":"unresolved","targets":["method_input:post#/methods/post/args/properties/steps/items"]},
{"run":0,"category":6,"type":[4,780],"secret":["no",20,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:post#/methods/post/args/properties/task","method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/task","state#/fields/handoff/field_type/object/task"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",160,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:follow#/methods/follow/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine/properties/event_id"]},
{"run":0,"category":5,"type":[6,1000],"secret":["no",210,"panel"],"personal":["no",90,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine/properties/line"]},
{"run":0,"category":1,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine/properties/status"]},
{"run":0,"category":4,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffLine/properties/timestamp"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",150,"contents"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/commits"]},
{"run":0,"category":7,"type":[5,960],"secret":["no",40,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/commits/items"]},
{"run":0,"category":0,"type":[7,800],"secret":["no",50,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/next"]},
{"run":0,"category":1,"type":[2,720],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/status"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/steps"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffPost/properties/steps/items"]},
{"run":0,"secret":["no",80,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun"]},
{"run":0,"category":5,"type":[10,980],"secret":["no",10,"panel"],"personal":["yes",890,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/actor_id"]},
{"run":0,"category":0,"type":[11,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/event_id"]},
{"run":0,"secret":["no",130,"contents"],"personal":["no",130,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/handoff"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/lines"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/lines/items"]},
{"run":0,"category":8,"type":[8,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/run_id"]},
{"run":0,"category":4,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/HandoffRun/properties/updated_at"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry"]},
{"run":0,"category":5,"type":[10,980],"secret":["no",10,"panel"],"personal":["yes",820,"panel"],"restricted":"yes","reasons":[1],"targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/actor_id"]},
{"run":0,"category":5,"type":[12,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/event_hash"]},
{"run":0,"category":0,"type":[11,790],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/event_id"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/kind"]},
{"run":0,"category":7,"type":[14,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/method"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/operation_id"]},
{"run":0,"category":0,"type":[15,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/plugin_id"]},
{"run":0,"category":0,"type":[16,1000],"secret":["no",130,"panel"],"personal":["no",150,"panel"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/session_id"]},
{"run":0,"category":1,"type":[2,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/status"]},
{"run":0,"category":4,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/$defs/LedgerEntry/properties/timestamp"]},
{"run":0,"secret":["no",80,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:follow#/methods/follow/returns/properties/entries"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:follow#/methods/follow/returns/properties/entries/items"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:follow#/methods/follow/returns/properties/handoffs"]},
{"run":0,"secret":["no",90,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:follow#/methods/follow/returns/properties/handoffs/items"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_result:follow#/methods/follow/returns/properties/procfs"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/properties/tip_event_id"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:follow#/methods/follow/returns/properties/truncated"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:post#/methods/post/returns"]},
{"run":0,"category":8,"type":[8,730],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:post#/methods/post/returns/properties/run_id"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",350,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/handoff"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["state#/fields/handoff/field_type/object/commits"]},
{"run":0,"category":7,"type":[5,930],"secret":["no",30,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["state#/fields/handoff/field_type/object/commits/field_type/array"]},
{"run":0,"category":6,"secret":["no",20,"model"],"personal":["no",140,"model"],"restricted":"no","targets":["state#/fields/handoff/field_type/object/next"]},
{"run":0,"category":1,"type":[13,760],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/handoff/field_type/object/status"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/handoff/field_type/object/steps"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["state#/fields/handoff/field_type/object/steps/field_type/array"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/handoff/field_type/object/steps/field_type/array/object/state"]},
{"run":0,"category":1,"type":[13,700],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/status"]}
]}"####,
    }
}
// End source-owned Jev field context.
