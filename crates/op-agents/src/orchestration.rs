//! Credential-free DTOs shared by the agents plugin, AgentController and the
//! bridge's native dispatch. Every method of design §4.7 derives from these
//! Rust types; there is no parallel schema source.
use crate::agent::{
    AgentAction, AgentOriginRecord, AgentStatus, EvidenceRef, MeasuredResults, MessageScope,
    StudyNoteRecord, WorkstackPhase, WorkstackResult, WorkstackLifecycle,
};
use crate::recipes::{
    AgentOrigin, ExecutorDelegationRole, IntentSpec, JudgmentDelegation, OperationBinding, PieceRef, TieBreakPolicy,
    ProviderDelegation, RecipeStatus, RunBudget, SourceRef, UtilityFeature, UtilityPolicy,
};
use anyhow::{Context, Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_PAGE: u16 = 64;
pub const MAX_PAGE: u16 = 256;

fn default_page() -> u16 {
    DEFAULT_PAGE
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PageInput {
    #[serde(default)]
    pub after: Option<String>,
    #[serde(default = "default_page")]
    #[schemars(range(min = 1, max = 256))]
    pub limit: u16,
    /// Optional exact record kind filter, e.g. `agent`, `workstack`.
    #[serde(default)]
    pub kind: Option<String>,
}

impl Default for PageInput {
    fn default() -> Self {
        Self {
            after: None,
            limit: DEFAULT_PAGE,
            kind: None,
        }
    }
}

impl PageInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.limit > 0 && self.limit <= MAX_PAGE,
            "page limit must be 1..=256"
        );
        if let Some(after) = &self.after {
            ensure!(
                !after.is_empty()
                    && after.len() <= 512
                    && !after.chars().any(char::is_control),
                "invalid page cursor"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdInput {
    pub id: String,
}

impl IdInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.id.is_empty()
                && self.id.len() <= 512
                && !self.id.chars().any(char::is_control),
            "invalid exact record identifier"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ComponentInput {
    pub component_id: String,
}

impl ComponentInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.component_id.is_empty()
                && self.component_id.len() <= 512
                && !self.component_id.chars().any(char::is_control),
            "invalid component identifier"
        );
        Ok(())
    }
}

/// Truthful outcome classification for every controller response.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MethodOutcome {
    Available,
    Unavailable,
    NeedsReview,
    Refused,
    NotFound,
}

/// One materialized record response. `record` is absent when the request was
/// refused or the backing authority was unavailable.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RecordOutput {
    pub outcome: MethodOutcome,
    #[serde(default)]
    pub record: Option<Value>,
    #[serde(default)]
    pub revision: Option<u64>,
    #[serde(default)]
    pub reason: Option<String>,
}

impl RecordOutput {
    pub fn available(record: Value, revision: u64) -> Self {
        Self {
            outcome: MethodOutcome::Available,
            record: Some(record),
            revision: Some(revision),
            reason: None,
        }
    }
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            outcome: MethodOutcome::Unavailable,
            record: None,
            revision: None,
            reason: Some(reason.into()),
        }
    }
    pub fn needs_review(reason: impl Into<String>) -> Self {
        Self {
            outcome: MethodOutcome::NeedsReview,
            record: None,
            revision: None,
            reason: Some(reason.into()),
        }
    }
    pub fn refused(reason: impl Into<String>) -> Self {
        Self {
            outcome: MethodOutcome::Refused,
            record: None,
            revision: None,
            reason: Some(reason.into()),
        }
    }
    pub fn not_found(reason: impl Into<String>) -> Self {
        Self {
            outcome: MethodOutcome::NotFound,
            record: None,
            revision: None,
            reason: Some(reason.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RecordPage {
    pub records: Vec<RecordOutput>,
    #[serde(default)]
    pub next_after: Option<String>,
    pub truncated: bool,
    #[serde(default)]
    pub outcome: Option<MethodOutcome>,
    #[serde(default)]
    pub reason: Option<String>,
}

impl RecordPage {
    pub fn empty() -> Self {
        Self {
            records: Vec::new(),
            next_after: None,
            truncated: false,
            outcome: Some(MethodOutcome::Available),
            reason: None,
        }
    }
}

/// Locator only. Admission also requires the workflow owner's matching
/// checkpoint and currently leased operation in the verified private scope.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowNodeLink {
    pub run_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub root_id: String,
    pub definition_version: u64,
}

/// A named group of readers, not a delegation or an operation grant. The
/// ordering is significant for the serial and pipeline strategies.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Coordination {
    pub strategy: CoordinationStrategy,
    pub agents: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum CoordinationStrategy {
    InTurn,
    SideBySide,
    FirstGood,
    Pipeline,
    Vote { threshold: u32 },
    Unanimous,
}

impl Coordination {
    pub fn validate(&self, lead: Option<&str>, intent: &IntentSpec) -> Result<()> {
        let lead = lead.context("coordination requires a named lead")?;
        ensure!(intent.read_only, "coordination is for read-only questions");
        ensure!(
            (2..crate::agent::MAX_ASKS_PER_ROOT as usize).contains(&self.agents.len()),
            "invalid participant count"
        );
        let mut unique = std::collections::BTreeSet::new();
        for id in &self.agents {
            crate::agent::validate_identifier("participant", id, crate::agent::MAX_AGENT_ID_BYTES)?;
            ensure!(id != lead && unique.insert(id), "duplicate participant or lead");
        }
        if let CoordinationStrategy::Vote { threshold } = self.strategy {
            ensure!((1..=self.agents.len() as u32).contains(&threshold), "invalid voting threshold");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SubmitIntentInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordination: Option<Coordination>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_node: Option<WorkflowNodeLink>,
    /// Optional named lead agent (a label; never authority).
    #[serde(default)]
    pub agent_id: Option<String>,
    /// Optional component that names its owner as lead.
    #[serde(default)]
    pub component_id: Option<String>,
    pub intent: IntentSpec,
    #[serde(default)]
    pub text_ref: Option<String>,
    /// An explicit effect, never inferred from the goal, source text or notes.
    #[serde(default)]
    pub operation: Option<RequestedOperation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestedOperation {
    pub plugin_id: String,
    pub method: String,
    /// Method input. For owned-container execution supply the catalog operation
    /// and clone path, not argv, an execution identity or an operation ID.
    pub arguments: Value,
}

impl SubmitIntentInput {
    pub fn validate(&self) -> Result<()> {
        if let Some(group) = &self.coordination {
            ensure!(
                self.operation.is_none() && self.workflow_node.is_none() && self.component_id.is_none(),
                "a group question cannot carry an operation, workflow or component"
            );
            group.validate(self.agent_id.as_deref(), &self.intent)?;
        }
        if let Some(agent) = &self.agent_id {
            crate::agent::validate_identifier("agent", agent, crate::agent::MAX_AGENT_ID_BYTES)?;
        }
        if let Some(component) = &self.component_id {
            crate::agent::validate_identifier(
                "component",
                component,
                crate::agent::MAX_COMPONENT_ID_BYTES,
            )?;
        }
        if let Some(text_ref) = &self.text_ref {
            crate::agent::validate_identifier(
                "message text reference",
                text_ref,
                crate::agent::MAX_MESSAGE_TEXT_REF_BYTES,
            )?;
        }
        if let Some(operation) = &self.operation {
            crate::agent::validate_identifier("operation plugin", &operation.plugin_id, 128)?;
            crate::agent::validate_identifier("operation method", &operation.method, 256)?;
            ensure!(
                operation.arguments.is_object()
                    && serde_json::to_vec(operation)?.len() <= crate::agent::MAX_MESSAGE_PAYLOAD_BYTES,
                "requested operation must have bounded object arguments"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunSummary {
    pub workstack_id: String,
    pub root_id: String,
    pub requestor_principal_id: String,
    pub requestor_session_id: String,
    #[serde(default)]
    pub lead_agent_id: Option<String>,
    pub lifecycle: crate::agent::WorkstackLifecycle,
    #[serde(default)]
    pub agents_asked: Vec<String>,
    #[serde(default)]
    pub phases: Vec<crate::agent::WorkstackPhase>,
    pub budget: crate::recipes::RunBudget,
    #[serde(default)]
    pub evidence: Vec<crate::agent::EvidenceRef>,
    #[serde(default)]
    pub result: Option<crate::agent::WorkstackResult>,
    pub revision: u64,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
    #[serde(default)]
    pub pending_reasons: Vec<String>,
    #[serde(default)]
    pub outcome: Option<MethodOutcome>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StudyNoteInput {
    pub source_locator: String,
    pub digest: String,
    pub lines: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StudyNotesInput {
    pub agent_id: String,
    #[schemars(length(min = 1, max = 64))]
    pub notes: Vec<StudyNoteInput>,
}

impl StudyNotesInput {
    pub fn validate(&self) -> Result<()> {
        crate::agent::validate_identifier(
            "agent",
            &self.agent_id,
            crate::agent::MAX_AGENT_ID_BYTES,
        )?;
        ensure!(
            !self.notes.is_empty() && self.notes.len() <= 64,
            "study notes must contain 1..=64 notes"
        );
        for note in &self.notes {
            ensure!(
                !note.source_locator.is_empty()
                    && note.source_locator.len() <= 1024
                    && !note.source_locator.chars().any(char::is_control),
                "study note has an invalid source locator"
            );
            crate::agent::validate_hex_digest(&note.digest)?;
            ensure!(
                note.notes.len() <= 8192 && note.lines.len() <= 128,
                "study note exceeds its length bound"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StepVersionInput {
    pub agent_id: String,
    #[serde(default)]
    pub base_digest: Option<String>,
    /// Canonical Zerolang hex source.
    pub source_hex: String,
    #[serde(default)]
    pub intent_digest: Option<String>,
    #[serde(default)]
    pub public_cases_digest: Option<String>,
    #[serde(default)]
    pub hidden_cases_digest: Option<String>,
}

impl StepVersionInput {
    pub fn validate(&self) -> Result<()> {
        crate::agent::validate_identifier(
            "agent",
            &self.agent_id,
            crate::agent::MAX_AGENT_ID_BYTES,
        )?;
        if let Some(base) = &self.base_digest {
            crate::agent::validate_hex_digest(base)?;
        }
        ensure!(
            !self.source_hex.is_empty() && self.source_hex.len() <= crate::agent::MAX_STEP_SOURCE_BYTES * 3,
            "step source is empty or exceeds its bound"
        );
        for digest in [&self.intent_digest, &self.public_cases_digest, &self.hidden_cases_digest]
            .into_iter()
            .flatten()
        {
            crate::agent::validate_hex_digest(digest)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GateStepResult {
    pub step: u8,
    pub name: String,
    pub passed: bool,
    pub detail: String,
    #[serde(default)]
    pub digests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StepGateOutput {
    pub agent_id: String,
    #[serde(default)]
    pub base_digest: Option<String>,
    pub candidate_digest: String,
    pub passed: bool,
    pub steps_run: Vec<GateStepResult>,
    #[serde(default)]
    pub first_failure: Option<GateStepResult>,
    #[serde(default)]
    pub outcome: Option<MethodOutcome>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StepCase {
    pub name: String,
    /// Input bytes for state + message + facts, as lowercase hex.
    pub input_hex: String,
    /// Expected out_state + out_actions bytes, as lowercase hex.
    pub output_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StepLimits {
    pub max_attempts_per_day: u32,
    pub max_spend_microunits: u64,
    pub max_input_bytes: u32,
    pub timeout_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StepGoalsInput {
    #[serde(default)]
    pub agent_id: Option<String>,
    pub intent: String,
    #[serde(default)]
    pub public_cases: Vec<StepCase>,
    /// Owner-only hidden cases; stored in core private state and never echoed.
    #[serde(default)]
    pub hidden_cases: Vec<StepCase>,
    #[serde(default)]
    pub measures: Vec<String>,
    pub limits: StepLimits,
    #[serde(default)]
    pub intent_digest: Option<String>,
    #[serde(default)]
    pub public_cases_digest: Option<String>,
    #[serde(default)]
    pub hidden_cases_digest: Option<String>,
}

impl StepGoalsInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.intent.is_empty() && self.intent.len() <= 16 * 1024,
            "step goals need an intent within 16 KiB"
        );
        ensure!(
            self.public_cases.len() <= 256
                && self.hidden_cases.len() <= 256
                && self.measures.len() <= 32,
            "step goals exceed their bounds"
        );
        ensure!(
            self.limits.max_attempts_per_day > 0
                && self.limits.max_attempts_per_day <= 32
                && self.limits.max_spend_microunits > 0
                && self.limits.max_input_bytes > 0
                && self.limits.max_input_bytes <= 128 * 1024
                && self.limits.timeout_ms > 0
                && self.limits.timeout_ms <= 30_000,
            "step limits are missing or out of bounds"
        );
        for digest in [
            &self.intent_digest,
            &self.public_cases_digest,
            &self.hidden_cases_digest,
        ]
        .into_iter()
        .flatten()
        {
            crate::agent::validate_hex_digest(digest)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RevisionInput {
    pub id: String,
    pub expected_revision: u64,
    #[serde(default)]
    pub note: Option<String>,
}

impl RevisionInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.id.is_empty()
                && self.id.len() <= 512
                && !self.id.chars().any(char::is_control),
            "invalid revision target identifier"
        );
        ensure!(
            self.expected_revision > 0,
            "expected revision must be a committed revision"
        );
        if let Some(note) = &self.note {
            ensure!(note.len() <= 4096, "revision note exceeds bound");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CorrectAgentInput {
    pub agent_id: String,
    pub expected_revision: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub components: Option<Vec<String>>,
    #[serde(default)]
    pub role: Option<String>,
    pub reason: String,
}

impl CorrectAgentInput {
    pub fn validate(&self) -> Result<()> {
        crate::agent::validate_identifier(
            "agent",
            &self.agent_id,
            crate::agent::MAX_AGENT_ID_BYTES,
        )?;
        ensure!(
            self.expected_revision > 0,
            "expected revision must be a committed revision"
        );
        ensure!(
            self.name.is_some()
                || self.purpose.is_some()
                || self.components.is_some()
                || self.role.is_some(),
            "correct_agent requires at least one non-grant correction"
        );
        ensure!(
            !self.reason.is_empty() && self.reason.len() <= 4096,
            "correction requires a bounded reason"
        );
        if let Some(role) = &self.role {
            crate::agent::validate_identifier("role", role, 128)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PutRoleInput {
    pub role: ExecutorDelegationRole,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

impl PutRoleInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.role.role_id.is_empty() && self.role.version > 0,
            "execution role needs an ID and version"
        );
        ensure!(
            self.role.inference.is_some() == self.role.judgment.is_some(),
            "provider delegation groups are coupled"
        );
        if let Some(expected) = self.expected_revision {
            ensure!(expected > 0, "expected revision must be committed");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PutUtilityPolicyInput {
    pub policy: UtilityPolicy,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

impl PutUtilityPolicyInput {
    pub fn validate(&self) -> Result<()> {
        self.policy.validate()?;
        if let Some(expected) = self.expected_revision {
            ensure!(expected > 0, "expected revision must be committed");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointDecision {
    Approve,
    Respond,
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ResumeCheckpointInput {
    pub checkpoint_id: String,
    pub expected_revision: u64,
    pub decision: CheckpointDecision,
    #[serde(default)]
    pub response: Option<Value>,
    #[serde(default)]
    pub reason: Option<String>,
}

impl ResumeCheckpointInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.checkpoint_id.is_empty()
                && self.checkpoint_id.len() <= 512
                && !self.checkpoint_id.chars().any(char::is_control),
            "invalid checkpoint identifier"
        );
        ensure!(
            self.expected_revision > 0,
            "expected checkpoint revision must be committed"
        );
        if self.decision == CheckpointDecision::Respond {
            ensure!(
                self.response.is_some(),
                "respond decision requires a structured response"
            );
        }
        Ok(())
    }
}

/// Closed classification for a final reasoning result.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningUnverified {
    NotReasoning,
    NoReasoningClaimed,
    ProviderCompletedUnverified,
    MissingOriginalFrame,
    SemanticJudgmentUnavailable,
    ReceiptGrounded,
    Withheld,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReasoningResult {
    Pending {
        reason: String,
        #[serde(default)]
        operation_id: Option<String>,
    },
    Available {
        result: Value,
        reasoning_unverified: ReasoningUnverified,
        #[serde(default)]
        receipt_refs: Vec<String>,
    },
    NotSatisfied {
        reason: String,
        #[serde(default)]
        missing_evidence: Vec<String>,
        #[serde(default)]
        original_effect_refs: Vec<String>,
        reasoning_unverified: ReasoningUnverified,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkstackResultOutput {
    pub workstack_id: String,
    pub result: ReasoningResult,
    pub reasoning_unverified: bool,
    pub classification: ReasoningUnverified,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl WorkstackResultOutput {
    pub fn pending(workstack_id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            workstack_id: workstack_id.into(),
            result: ReasoningResult::Pending {
                reason: reason.into(),
                operation_id: None,
            },
            reasoning_unverified: true,
            classification: ReasoningUnverified::ProviderCompletedUnverified,
            notes: Vec::new(),
        }
    }
    pub fn not_satisfied(
        workstack_id: impl Into<String>,
        reason: impl Into<String>,
        missing_evidence: Vec<String>,
        original_effect_refs: Vec<String>,
    ) -> Self {
        Self {
            workstack_id: workstack_id.into(),
            result: ReasoningResult::NotSatisfied {
                reason: reason.into(),
                missing_evidence,
                original_effect_refs,
                reasoning_unverified: ReasoningUnverified::NoReasoningClaimed,
            },
            reasoning_unverified: true,
            classification: ReasoningUnverified::NoReasoningClaimed,
            notes: Vec::new(),
        }
    }
}

/// A persisted pending checkpoint record (shared by agents and workflows).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PendingCheckpointRecord {
    pub checkpoint_id: String,
    pub domain: String,
    pub run_id: String,
    pub task_or_node_id: String,
    pub revision: u64,
    pub kind: String,
    pub response_schema: Value,
    pub pending_plan_hash: String,
    pub arguments_hash: String,
    #[serde(default)]
    pub requester_scope: Option<Value>,
    #[serde(default)]
    pub executor_delegation_ref: Option<String>,
    pub approver_capability: String,
    #[serde(default)]
    pub prior_receipts: Vec<String>,
    #[serde(default)]
    pub consumed: bool,
}

impl PendingCheckpointRecord {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.revision > 0 && !self.checkpoint_id.is_empty(),
            "pending checkpoint needs a committed revision"
        );
        ensure!(
            self.domain == "agents" || self.domain == "workflows",
            "pending checkpoint domain is unsupported"
        );
        ensure!(
            self.pending_plan_hash.len() == 64 && self.arguments_hash.len() == 64,
            "pending checkpoint hashes must be SHA-256"
        );
        crate::recipes::validate_contract(&self.response_schema)
            .context("pending checkpoint response schema is invalid")?;
        ensure!(
            !self.approver_capability.is_empty(),
            "pending checkpoint lacks required approver capability"
        );
        Ok(())
    }
}


/// A structured, typed view of one lasting agent for API/UI consumers.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentView {
    pub agent_id: String,
    pub components: Vec<String>,
    pub role: String,
    pub status: AgentStatus,
    pub definition_version: u64,
    pub step_digest: Option<String>,
    pub previous_step_digest: Option<String>,
    pub revision: u64,
    pub measured_results: MeasuredResults,
    pub origin: AgentOriginRecord,
    pub held_version: Option<u64>,
    pub open_request_count: u32,
    pub notes_revision: u64,
    pub study_notes: Vec<StudyNoteRecord>,
    pub step_goals_digest: Option<String>,
    pub step_goals_summary: Option<String>,
    pub last_input_digest: Option<String>,
    pub last_actions: Vec<AgentAction>,
    pub open_workstacks: Vec<RunSummary>,
    pub definition: Option<AgentDefinitionView>,
    pub step_versions: Vec<AgentStepVersionView>,
    pub updated_at_unix_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentSummary {
    pub agent_id: String,
    pub components: Vec<String>,
    pub role: String,
    pub status: AgentStatus,
    pub definition_version: u64,
    pub step_digest: Option<String>,
    pub revision: u64,
    pub open_request_count: u32,
    pub updated_at_unix_ms: i64,
}

impl AgentSummary {
    pub fn from_view(view: &AgentView) -> Self {
        Self {
            agent_id: view.agent_id.clone(),
            components: view.components.clone(),
            role: view.role.clone(),
            status: view.status,
            definition_version: view.definition_version,
            step_digest: view.step_digest.clone(),
            revision: view.revision,
            open_request_count: view.open_request_count,
            updated_at_unix_ms: view.updated_at_unix_ms,
        }
    }
}

/// Immutable definition version with provenance and typed contracts.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentDefinitionView {
    pub agent_id: String,
    pub version: u64,
    pub content_digest: String,
    pub name: String,
    pub purpose: String,
    pub status: RecipeStatus,
    pub components: Vec<String>,
    pub neighbours: Vec<String>,
    pub piece_refs: Vec<PieceRef>,
    pub source_refs: Vec<SourceRef>,
    pub input_contract: Value,
    pub output_contract: Value,
    pub execution_role_id: Option<String>,
    pub required_operations: Vec<OperationBinding>,
    pub origin: AgentOrigin,
    pub parent_version: Option<u64>,
    pub changed: String,
}

/// Safe metadata for one immutable step version record.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentStepVersionView {
    pub digest: String,
    pub form_version: u16,
    pub passed_gate: bool,
    pub steps_run: Vec<GateStepResult>,
    pub first_failure: Option<GateStepResult>,
    pub created_at_unix_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentOutput {
    pub outcome: MethodOutcome,
    pub agent: Option<AgentView>,
    pub revision: Option<u64>,
    pub reason: Option<String>,
}

impl AgentOutput {
    pub fn available(agent: AgentView, revision: u64) -> Self {
        Self {
            outcome: MethodOutcome::Available,
            revision: Some(revision),
            agent: Some(agent),
            reason: None,
        }
    }
    pub fn not_found(reason: impl Into<String>) -> Self {
        Self {
            outcome: MethodOutcome::NotFound,
            agent: None,
            revision: None,
            reason: Some(reason.into()),
        }
    }
    pub fn refused(reason: impl Into<String>) -> Self {
        Self {
            outcome: MethodOutcome::Refused,
            agent: None,
            revision: None,
            reason: Some(reason.into()),
        }
    }
    pub fn needs_review(reason: impl Into<String>) -> Self {
        Self {
            outcome: MethodOutcome::NeedsReview,
            agent: None,
            revision: None,
            reason: Some(reason.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentPage {
    pub agents: Vec<AgentSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<ExternalInventory>,
    pub next_after: Option<String>,
    pub truncated: bool,
    pub outcome: MethodOutcome,
    pub reason: Option<String>,
}

/// Authorized configuration metadata, never native agents or execution grants.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExternalInventory {
    pub source_id: String,
    pub source_revision: String,
    pub total: u64,
    pub entries: Vec<crate::recipes::ImportedEntry>,
}

/// Durable, safe activity log entry for every agent action/transition.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentActivityRecord {
    pub agent_id: String,
    pub sequence: u64,
    pub kind: AgentActivityKind,
    #[serde(default)]
    pub workstack_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub message_id: Option<String>,
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub step_digest: Option<String>,
    #[serde(default)]
    pub input_digest: Option<String>,
    pub status: String,
    #[serde(default)]
    pub detail: Value,
    pub created_at: String,
}

impl AgentActivityRecord {
    pub fn validate(&self) -> Result<()> {
        crate::agent::validate_identifier(
            "agent",
            &self.agent_id,
            crate::agent::MAX_AGENT_ID_BYTES,
        )?;
        ensure!(self.sequence > 0, "activity sequence must be positive");
        ensure!(
            !self.status.is_empty() && self.status.len() <= 128,
            "activity status is invalid"
        );
        let detail = serde_json::to_vec(&self.detail)?;
        ensure!(detail.len() <= 4096, "activity detail exceeds its safe bound");
        ensure!(
            !self.created_at.is_empty() && self.created_at.len() <= 64,
            "activity timestamp is invalid"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentActivityKind {
    RequestAccepted,
    WorkstackCreated,
    WorkstackStateChanged,
    MessageQueued,
    MessageCommitted,
    MessageRead,
    StepStarted,
    StepCompleted,
    StepRefused,
    StepMalformed,
    StepTimeout,
    StepGateRefused,
    ActionPlanned,
    ActionValidated,
    ActionRejected,
    OperationBound,
    CallDispatched,
    CallOutcome,
    CallReceiptLinked,
    AskCommitted,
    ReplyDelivered,
    RunStarted,
    StudyNoteAdded,
    StudyNoteDropped,
    StepVersionChanged,
    DefinitionVersionChanged,
    OwnershipChanged,
    StatusChanged,
    Held,
    Released,
    Disabled,
    Corrected,
    CheckpointCreated,
    CheckpointResumed,
    Error,
    Other,
}

impl AgentActivityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RequestAccepted => "request_accepted",
            Self::WorkstackCreated => "workstack_created",
            Self::WorkstackStateChanged => "workstack_state_changed",
            Self::MessageQueued => "message_queued",
            Self::MessageCommitted => "message_committed",
            Self::MessageRead => "message_read",
            Self::StepStarted => "step_started",
            Self::StepCompleted => "step_completed",
            Self::StepRefused => "step_refused",
            Self::StepMalformed => "step_malformed",
            Self::StepTimeout => "step_timeout",
            Self::StepGateRefused => "step_gate_refused",
            Self::ActionPlanned => "action_planned",
            Self::ActionValidated => "action_validated",
            Self::ActionRejected => "action_rejected",
            Self::OperationBound => "operation_bound",
            Self::CallDispatched => "call_dispatched",
            Self::CallOutcome => "call_outcome",
            Self::CallReceiptLinked => "call_receipt_linked",
            Self::AskCommitted => "ask_committed",
            Self::ReplyDelivered => "reply_delivered",
            Self::RunStarted => "run_started",
            Self::StudyNoteAdded => "study_note_added",
            Self::StudyNoteDropped => "study_note_dropped",
            Self::StepVersionChanged => "step_version_changed",
            Self::DefinitionVersionChanged => "definition_version_changed",
            Self::OwnershipChanged => "ownership_changed",
            Self::StatusChanged => "status_changed",
            Self::Held => "held",
            Self::Released => "released",
            Self::Disabled => "disabled",
            Self::Corrected => "corrected",
            Self::CheckpointCreated => "checkpoint_created",
            Self::CheckpointResumed => "checkpoint_resumed",
            Self::Error => "error",
            Self::Other => "other",
        }
    }
    pub fn parse(value: &str) -> Self {
        serde_json::from_value(Value::String(value.to_owned())).unwrap_or(Self::Other)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentActivityListInput {
    pub agent_id: String,
    #[serde(default)]
    pub after_sequence: Option<u64>,
    #[serde(default = "default_page")]
    #[schemars(range(min = 1, max = 256))]
    pub limit: u16,
}
impl AgentActivityListInput {
    pub fn validate(&self) -> Result<()> {
        crate::agent::validate_identifier(
            "agent",
            &self.agent_id,
            crate::agent::MAX_AGENT_ID_BYTES,
        )?;
        ensure!(
            self.limit > 0 && self.limit <= MAX_PAGE,
            "activity page limit must be 1..=256"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentActivityIdInput {
    pub agent_id: String,
    pub sequence: u64,
}
impl AgentActivityIdInput {
    pub fn validate(&self) -> Result<()> {
        crate::agent::validate_identifier(
            "agent",
            &self.agent_id,
            crate::agent::MAX_AGENT_ID_BYTES,
        )?;
        ensure!(self.sequence > 0, "activity sequence must be positive");
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentActivityOutput {
    pub outcome: MethodOutcome,
    pub activity: Option<AgentActivityRecord>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentActivityPage {
    pub activities: Vec<AgentActivityRecord>,
    pub next_after: Option<u64>,
    pub truncated: bool,
    pub outcome: MethodOutcome,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRoleView {
    pub role_id: String,
    pub version: u64,
    pub enabled: bool,
    pub executor_principal_id: String,
    pub container_id: String,
    pub requestor_principal_id: String,
    pub project_id: String,
    pub resource_prefixes: Vec<String>,
    pub read_only: bool,
    pub operations: Vec<OperationBinding>,
    pub inference: Option<ProviderDelegation>,
    pub judgment: Option<JudgmentDelegation>,
    pub expires_unix_ms: i64,
    pub budget: RunBudget,
    pub disclose_result: bool,
    pub approved_by: String,
    pub disabled: bool,
    pub retired: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRoleOutput {
    pub outcome: MethodOutcome,
    pub role: Option<ExecutionRoleView>,
    pub revision: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRolePage {
    pub roles: Vec<ExecutionRoleView>,
    pub next_after: Option<String>,
    pub truncated: bool,
    pub outcome: MethodOutcome,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UtilityPolicyView {
    pub policy_id: String,
    pub version: u64,
    pub project_id: String,
    pub enabled: bool,
    pub approved_by: String,
    pub features: Vec<UtilityFeature>,
    pub minimum_score: i64,
    pub minimum_margin: u64,
    pub ties_require_review: bool,
    #[serde(default)]
    pub tie_break: TieBreakPolicy,
    pub judgment_policy_version: String,
    pub disabled: bool,
    pub retired: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UtilityPolicyOutput {
    pub outcome: MethodOutcome,
    pub policy: Option<UtilityPolicyView>,
    pub revision: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UtilityPolicyPage {
    pub policies: Vec<UtilityPolicyView>,
    pub next_after: Option<String>,
    pub truncated: bool,
    pub outcome: MethodOutcome,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkstackPage {
    pub workstacks: Vec<RunSummary>,
    pub next_after: Option<String>,
    pub truncated: bool,
    pub outcome: MethodOutcome,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PendingCheckpointOutput {
    pub outcome: MethodOutcome,
    pub checkpoint: Option<PendingCheckpointRecord>,
    pub revision: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PendingCheckpointPage {
    pub checkpoints: Vec<PendingCheckpointRecord>,
    pub next_after: Option<String>,
    pub truncated: bool,
    pub outcome: MethodOutcome,
    pub reason: Option<String>,
}


#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ComponentSyncInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ComponentSyncOutput {
    pub scanned: u64,
    pub created: u64,
    pub changed: u64,
    pub retired: u64,
    pub skipped_unreadable: u64,
}
