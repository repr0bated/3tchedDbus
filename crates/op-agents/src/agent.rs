//! Lasting agent, message, state, version and workstack records.
//!
//! Everything in this module is credential-free, serializable data. Authority
//! (grants, identities, admission and receipts) stays with the role container
//! and the bridge controller. An agent ID is always a label on the record, never
//! an authority or a permission.
use crate::recipes::{
    AgentDefinition, AgentOrigin, IntentSpec, OperationBinding, PieceRef, RunBudget, SourceRef,
};
use anyhow::{Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const AGENT_DOMAIN: &str = "agents";
pub const MAX_AGENT_ID_BYTES: usize = 256;
pub const MAX_COMPONENT_ID_BYTES: usize = 512;
pub const MAX_MESSAGE_TEXT_REF_BYTES: usize = 512;
pub const MAX_WORKSTACK_PHASES: usize = 64;
pub const MAX_WORKSTACK_AGENTS: usize = 64;
pub const MAX_WORKSTACK_EVIDENCE: usize = 128;
pub const MAX_MESSAGE_PAYLOAD_BYTES: usize = 8 * 1024;
pub const AGENT_STATE_BYTES: usize = 16 * 1024;
pub const MAX_STEP_SOURCE_BYTES: usize = 64 * 1024;
pub const MAX_ASKS_PER_ROOT: u32 = 64;
pub const MAX_ASK_DEPTH: u8 = 8;
pub const MAX_STEPS_PER_REQUEST: u32 = 32;
pub const MAX_ACTIVE_AGENTS: usize = 64;

/// Validate a stable record identifier. Control characters are never accepted.
pub fn validate_identifier(prefix: &str, value: &str, max_bytes: usize) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= max_bytes
            && !value.chars().any(char::is_control)
            && !value.bytes().any(|b| b < 32 || b == 127),
        "invalid {prefix} identifier"
    );
    Ok(())
}

pub fn validate_hex_digest(value: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "expected lowercase SHA-256 digest"
    );
    Ok(())
}

pub fn agent_key(agent_id: &str) -> String {
    format!("agent:{agent_id}")
}

pub fn agent_version_key(agent_id: &str, version: u64) -> String {
    format!("agent_version:{agent_id}:{version:020}")
}

pub fn agent_state_key(agent_id: &str) -> String {
    format!("agent_state:{agent_id}")
}

pub fn owner_key(component_id: &str) -> String {
    format!("owner:{component_id}")
}

pub fn message_key(agent_id: &str, sequence: u64) -> String {
    format!("message:{agent_id}:{sequence:020}")
}

pub fn step_key(digest: &str) -> String {
    format!("step:{digest}")
}

pub fn workstack_key(workstack_id: &str) -> String {
    format!("workstack:{workstack_id}")
}

pub fn agent_activity_key(agent_id: &str, sequence: u64) -> String {
    format!("agent_activity:{agent_id}:{sequence:020}")
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Active,
    Held,
    Disabled,
    Retired,
}

impl AgentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Held => "held",
            Self::Disabled => "disabled",
            Self::Retired => "retired",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentOriginRecord {
    pub kind: AgentOrigin,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct MeasuredResults {
    #[serde(default)]
    pub finished_requests: u64,
    #[serde(default)]
    pub failed_requests: u64,
    #[serde(default)]
    pub reviews_asked: u64,
    #[serde(default)]
    pub replies_sent_back: u64,
    #[serde(default)]
    pub open_past_deadline: u64,
    #[serde(default)]
    pub average_cost_microunits: u64,
    #[serde(default)]
    pub steps_recorded: u64,
    #[serde(default)]
    pub refused_answers: u64,
    #[serde(default)]
    pub updated_at_unix_ms: i64,
}

impl MeasuredResults {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.average_cost_microunits <= 1_000_000_000_000,
            "measured cost exceeds bound"
        );
        ensure!(
            self.finished_requests <= 1_000_000_000
                && self.failed_requests <= 1_000_000_000
                && self.reviews_asked <= 1_000_000_000
                && self.replies_sent_back <= 1_000_000_000
                && self.open_past_deadline <= 1_000_000_000,
            "measured result counters exceed bound"
        );
        Ok(())
    }
}

/// One durable agent record (`agent:<id>`).
///
/// Deliberately has no grant, principal, credential, container or connection
/// field: agents work with their role container's grants only.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StudyNoteRecord {
    pub source_locator: String,
    pub digest: String,
    pub lines: String,
    pub notes: String,
    pub added_at_unix_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentRecord {
    pub agent_id: String,
    #[serde(default)]
    pub components: Vec<String>,
    pub role: String,
    pub status: AgentStatus,
    pub definition_version: u64,
    #[serde(default)]
    pub step_digest: Option<String>,
    #[serde(default)]
    pub previous_step_digest: Option<String>,
    pub revision: u64,
    #[serde(default)]
    pub results: MeasuredResults,
    pub origin: AgentOriginRecord,
    #[serde(default)]
    pub held_version: Option<u64>,
    #[serde(default)]
    pub open_request_count: u32,
    #[serde(default)]
    pub notes_revision: u64,
    #[serde(default)]
    pub notes: Vec<StudyNoteRecord>,
    #[serde(default = "default_next_sequence")]
    pub next_message_sequence: u64,
    #[serde(default = "default_next_sequence")]
    pub next_activity_sequence: u64,
    #[serde(default)]
    pub step_goals: Option<serde_json::Value>,
    #[serde(default)]
    pub last_input_digest: Option<String>,
    #[serde(default)]
    pub last_actions: Vec<AgentAction>,
    #[serde(default)]
    pub updated_at_unix_ms: i64,
}

fn default_next_sequence() -> u64 {
    1
}

impl AgentRecord {
    pub fn validate(&self) -> Result<()> {
        validate_identifier("agent", &self.agent_id, MAX_AGENT_ID_BYTES)?;
        validate_identifier("role", &self.role, 128)?;
        ensure!(
            self.definition_version > 0 && self.revision > 0,
            "agent record needs a committed definition and revision"
        );
        let mut seen = BTreeSet::new();
        for component in &self.components {
            validate_identifier("component", component, MAX_COMPONENT_ID_BYTES)?;
            ensure!(seen.insert(component), "duplicate owned component");
        }
        for digest in [&self.step_digest, &self.previous_step_digest]
            .into_iter()
            .flatten()
        {
            validate_hex_digest(digest)?;
        }
        self.results.validate()?;
        ensure!(
            self.next_message_sequence > 0 && self.next_activity_sequence > 0,
            "agent message and activity sequences must be positive"
        );
        for note in &self.notes {
            ensure!(
                !note.source_locator.is_empty() && note.source_locator.len() <= 1024,
                "study note source exceeds bound"
            );
            validate_hex_digest(&note.digest)?;
            ensure!(
                note.notes.len() <= 8192 && note.lines.len() <= 128,
                "study note exceeds bound"
            );
        }
        if let Some(digest) = &self.last_input_digest {
            validate_hex_digest(digest)?;
        }
        ensure!(
            self.last_actions.len() <= 64,
            "agent recorded more than 64 step actions"
        );
        if let Some(version) = self.held_version {
            ensure!(
                version > 0 && version <= self.definition_version,
                "held version is not a published definition"
            );
        }
        Ok(())
    }

    pub fn accepts_new_messages(&self) -> bool {
        matches!(self.status, AgentStatus::Active | AgentStatus::Held)
    }

    pub fn pinned_step(&self) -> Option<&str> {
        self.step_digest.as_deref()
    }
}

/// Immutable definition of a lasting agent (`agent_version:<id>:<n>`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentVersion {
    pub agent_id: String,
    pub version: u64,
    pub content_digest: String,
    pub name: String,
    pub purpose: String,
    #[serde(default)]
    pub components: Vec<String>,
    #[serde(default)]
    pub neighbours: Vec<String>,
    #[serde(default)]
    pub source_refs: Vec<SourceRef>,
    #[serde(default)]
    pub piece_refs: Vec<PieceRef>,
    pub input_contract: Value,
    pub output_contract: Value,
    pub execution_role_id: Option<String>,
    #[serde(default)]
    pub required_operations: Vec<OperationBinding>,
    pub origin: AgentOrigin,
    #[serde(default)]
    pub parent_version: Option<u64>,
    #[serde(default)]
    pub changed: String,
}

impl AgentVersion {
    pub fn from_definition(
        definition: &AgentDefinition,
        parent_version: Option<u64>,
        changed: impl Into<String>,
    ) -> Self {
        Self {
            agent_id: definition.agent_id.clone(),
            version: definition.version,
            content_digest: definition.content_digest.clone(),
            name: definition.name.clone(),
            purpose: definition.purpose.clone(),
            components: definition.components.clone(),
            neighbours: definition.neighbours.clone(),
            source_refs: definition.source_refs.clone(),
            piece_refs: definition.piece_refs.clone(),
            input_contract: definition.input_contract.clone(),
            output_contract: definition.output_contract.clone(),
            execution_role_id: definition.execution_role_id.clone(),
            required_operations: definition.required_operations.clone(),
            origin: definition.origin.clone(),
            parent_version,
            changed: changed.into(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_identifier("agent", &self.agent_id, MAX_AGENT_ID_BYTES)?;
        ensure!(self.version > 0, "agent version must be positive");
        validate_hex_digest(&self.content_digest)?;
        ensure!(
            !self.name.is_empty() && !self.purpose.is_empty(),
            "agent version needs a name and purpose"
        );
        if let Some(parent) = self.parent_version {
            ensure!(
                parent > 0 && parent < self.version,
                "agent version parent must be older"
            );
        }
        for component in &self.components {
            validate_identifier("component", component, MAX_COMPONENT_ID_BYTES)?;
        }
        Ok(())
    }
}

/// The private 16 KiB state owned by one agent's step (`agent_state:<id>`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentState {
    pub agent_id: String,
    pub form_version: u16,
    pub state_hex: String,
    pub digest: String,
    pub updated_at_unix_ms: i64,
}

impl AgentState {
    pub fn empty(agent_id: impl Into<String>, digest: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            form_version: 1,
            state_hex: "00".repeat(AGENT_STATE_BYTES),
            digest: digest.into(),
            updated_at_unix_ms: chrono::Utc::now().timestamp_millis(),
        }
    }
    pub fn validate(&self) -> Result<()> {
        validate_identifier("agent state", &self.agent_id, MAX_AGENT_ID_BYTES)?;
        ensure!(self.form_version > 0, "agent state form version is missing");
        ensure!(
            self.state_hex.len() == AGENT_STATE_BYTES * 2
                && self
                    .state_hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "agent state must be exactly {AGENT_STATE_BYTES} hex bytes"
        );
        validate_hex_digest(&self.digest)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentMessageKind {
    Request,
    Reply,
    Event,
    Result,
    ComponentChanged,
    ComponentGone,
    Improve,
    BusyUpstream,
    Control,
    Review,
    Study,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MessageScope {
    pub project_id: String,
    #[serde(default)]
    pub resources: Vec<String>,
    pub read_only: bool,
}

impl MessageScope {
    pub fn narrows(&self, parent: &Self) -> bool {
        if self.project_id != parent.project_id {
            return false;
        }
        if parent.read_only && !self.read_only {
            return false;
        }
        for resource in &self.resources {
            let inside = parent.resources.iter().any(|prefix| {
                prefix == "/"
                    || resource == prefix
                    || resource
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with('/'))
            });
            if !inside {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MessageRecord {
    pub message_id: String,
    pub agent_id: String,
    pub sequence: u64,
    /// Sender agent ID, or `user` / `system` / `workflow` for host origins.
    pub sender: String,
    pub kind: AgentMessageKind,
    #[serde(default)]
    pub workstack_id: Option<String>,
    #[serde(default)]
    pub root_id: Option<String>,
    #[serde(default)]
    pub budget_share: Option<RunBudget>,
    #[serde(default)]
    pub scope: Option<MessageScope>,
    #[serde(default)]
    pub evidence_wanted: Vec<String>,
    #[serde(default)]
    pub text_ref: Option<String>,
    #[serde(default)]
    pub payload: Value,
    #[serde(default)]
    pub reply_to: Option<String>,
    #[serde(default)]
    pub receipts: Vec<String>,
    #[serde(default)]
    pub missing_evidence: Vec<String>,
    #[serde(default)]
    pub depth: u8,
    #[serde(default)]
    pub read: bool,
    pub created_at_unix_ms: i64,
    pub revision: u64,
}

impl MessageRecord {
    pub fn validate(&self) -> Result<()> {
        validate_identifier("message", &self.agent_id, MAX_AGENT_ID_BYTES)?;
        ensure!(
            self.sequence > 0 && self.revision > 0,
            "message needs a committed sequence and revision"
        );
        validate_identifier("sender", &self.sender, MAX_AGENT_ID_BYTES)?;
        ensure!(
            self.depth <= MAX_ASK_DEPTH,
            "message ask depth exceeds the shared limit"
        );
        if let Some(text_ref) = &self.text_ref {
            validate_identifier(
                "message text reference",
                text_ref,
                MAX_MESSAGE_TEXT_REF_BYTES,
            )?;
        }
        let payload = serde_json::to_vec(&self.payload)?;
        ensure!(
            payload.len() <= MAX_MESSAGE_PAYLOAD_BYTES,
            "message payload exceeds bound"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkstackLifecycle {
    Accepted,
    Led,
    Working,
    Satisfied,
    Blocked,
    NeedsReview,
    Paused,
    CancelRequested,
    Cancelled,
    Failed,
    Interrupted,
    OutcomeUnknown,
}

impl WorkstackLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Led => "led",
            Self::Working => "working",
            Self::Satisfied => "satisfied",
            Self::Blocked => "blocked",
            Self::NeedsReview => "needs_review",
            Self::Paused => "paused",
            Self::CancelRequested => "cancel_requested",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkstackPhase {
    pub phase_id: String,
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub lead_agent_id: Option<String>,
    #[serde(default)]
    pub task_ids: Vec<String>,
    #[serde(default)]
    pub receipts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    pub kind: String,
    pub reference: String,
    #[serde(default)]
    pub satisfied: bool,
    #[serde(default)]
    pub digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkstackResult {
    pub outcome: String,
    pub summary: String,
    #[serde(default)]
    pub receipt_refs: Vec<String>,
    #[serde(default)]
    pub reasoning_unverified: bool,
}

/// One request record (`workstack:<id>`), deliberately distinct from workflow,
/// run, task and operation IDs.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SelectionRejection {
    pub candidate_id: String,
    pub feasibility_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkstackDecision {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead_choice: Option<crate::recipes::LeadChoiceRecording>,
    pub decision_revision: u64,
    pub outcome: String,
    #[serde(default)]
    pub candidates_considered: Vec<String>,
    #[serde(default)]
    pub rejected: Vec<SelectionRejection>,
    #[serde(default)]
    pub stage1_request_digest: Option<String>,
    #[serde(default)]
    pub stage1_question_revision: Option<String>,
    #[serde(default)]
    pub stage2_request_digest: Option<String>,
    #[serde(default)]
    pub stage2_question_revision: Option<String>,
    #[serde(default)]
    pub chosen_agent_id: Option<String>,
    #[serde(default)]
    pub chosen_pins: Vec<String>,
    #[serde(default)]
    pub policy_revision: Option<u64>,
    #[serde(default)]
    pub utility_inputs: Option<BTreeMap<String, i64>>,
    #[serde(default)]
    pub utility_result: Option<i64>,
    pub budget_allocation: RunBudget,
    #[serde(default)]
    pub parent_receipts: Vec<String>,
    #[serde(default)]
    pub child_receipts: Vec<String>,
}

/// A participant's own evidence and bounded answer. A vote cannot stand in
/// for another participant's receipt, or satisfy an operation.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentReply {
    pub agent_id: String,
    pub evidence_ref: String,
    pub answer: WorkstackResult,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkstackRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordination: Option<crate::orchestration::Coordination>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replies: Vec<AgentReply>,
    pub workstack_id: String,
    pub intent: IntentSpec,
    pub requestor_principal_id: String,
    pub requestor_session_id: String,
    #[serde(default)]
    pub lead_agent_id: Option<String>,
    #[serde(default)]
    pub named_agent_id: Option<String>,
    #[serde(default)]
    pub component_id: Option<String>,
    #[serde(default)]
    pub agents_asked: Vec<String>,
    #[serde(default)]
    pub phases: Vec<WorkstackPhase>,
    pub budget: RunBudget,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default)]
    pub result: Option<WorkstackResult>,
    pub lifecycle: WorkstackLifecycle,
    pub root_id: String,
    #[serde(default)]
    pub depth: u8,
    #[serde(default)]
    pub expansion_count: u8,
    #[serde(default)]
    pub pending_reasons: Vec<String>,
    #[serde(default)]
    pub workflow_refs: Vec<String>,
    #[serde(default)]
    pub ask_refs: Vec<String>,
    #[serde(default)]
    pub decision: Option<WorkstackDecision>,
    #[serde(default)]
    pub decision_history: Vec<WorkstackDecision>,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
    pub revision: u64,
}

impl WorkstackRecord {
    pub fn validate(&self) -> Result<()> {
        validate_identifier("workstack", &self.workstack_id, 256)?;
        ensure!(
            self.workstack_id.starts_with("workstack:"),
            "workstack identifier must carry its own prefix"
        );
        ensure!(
            !self.workstack_id.starts_with("workflow:")
                && !self.workstack_id.starts_with("run:")
                && !self.workstack_id.starts_with("task:")
                && !self.workstack_id.starts_with("operation:"),
            "workstack identifier aliases another domain"
        );
        validate_identifier("requestor", &self.requestor_principal_id, 256)?;
        validate_identifier("requestor session", &self.requestor_session_id, 256)?;
        validate_identifier("root", &self.root_id, 256)?;
        ensure!(self.revision > 0, "workstack needs a committed revision");
        ensure!(
            self.phases.len() <= MAX_WORKSTACK_PHASES
                && self.agents_asked.len() <= MAX_WORKSTACK_AGENTS
                && self.evidence.len() <= MAX_WORKSTACK_EVIDENCE
                && self.decision_history.len() <= 16,
            "workstack bounds exceeded"
        );
        ensure!(
            self.depth <= MAX_ASK_DEPTH && self.expansion_count <= MAX_ASKS_PER_ROOT as u8,
            "workstack depth or expansion exceeds the shared profile"
        );
        ensure!(
            self.intent.budget == self.budget,
            "workstack budget differs from its pinned intent"
        );
        let unique: BTreeSet<_> = self.agents_asked.iter().collect();
        ensure!(
            unique.len() == self.agents_asked.len(),
            "workstack repeats an asked agent"
        );
        if let Some(group) = &self.coordination {
            group.validate(self.named_agent_id.as_deref(), &self.intent)?;
            ensure!(
                self.component_id.is_none()
                    && self.lead_agent_id.as_ref().is_none_or(|lead| Some(lead) == self.named_agent_id.as_ref())
                    && self.agents_asked.iter().all(|id| group.agents.contains(id)),
                "coordination membership changed"
            );
            let mut voters = BTreeSet::new();
            for reply in &self.replies {
                ensure!(
                    unique.contains(&reply.agent_id)
                        && voters.insert(&reply.agent_id)
                        && self.evidence.iter().any(|e| e.satisfied && e.reference == reply.evidence_ref),
                    "reply not bound to a unique asked agent and satisfied evidence"
                );
            }
        } else {
            ensure!(self.replies.is_empty(), "participant replies require a group");
        }
        if let Some(lead) = &self.lead_agent_id {
            validate_identifier("lead agent", lead, MAX_AGENT_ID_BYTES)?;
        }
        Ok(())
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self.lifecycle,
            WorkstackLifecycle::Satisfied
                | WorkstackLifecycle::Cancelled
                | WorkstackLifecycle::Failed
                | WorkstackLifecycle::Interrupted
                | WorkstackLifecycle::OutcomeUnknown
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentActionKind {
    Think,
    Find,
    Ask,
    Reply,
    Call,
    Run,
    Study,
    Improve,
    Split,
    Merge,
    Wait,
    Review,
    Finish,
}

impl AgentActionKind {
    pub fn code(self) -> u16 {
        match self {
            Self::Think => 1,
            Self::Find => 2,
            Self::Ask => 3,
            Self::Reply => 4,
            Self::Call => 5,
            Self::Run => 6,
            Self::Study => 7,
            Self::Improve => 8,
            Self::Split => 9,
            Self::Merge => 10,
            Self::Wait => 11,
            Self::Review => 12,
            Self::Finish => 13,
        }
    }
    pub fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => Self::Think,
            2 => Self::Find,
            3 => Self::Ask,
            4 => Self::Reply,
            5 => Self::Call,
            6 => Self::Run,
            7 => Self::Study,
            8 => Self::Improve,
            9 => Self::Split,
            10 => Self::Merge,
            11 => Self::Wait,
            12 => Self::Review,
            13 => Self::Finish,
            _ => return None,
        })
    }
}

/// Typed action decoded from a validated step answer. Handles are resolved by
/// the host via the same facts table that was offered for that call.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentAction {
    pub kind: AgentActionKind,
    #[serde(default)]
    pub target: Option<u32>,
    #[serde(default)]
    pub secondary: Option<u32>,
    #[serde(default)]
    pub tertiary: Option<u32>,
    #[serde(default)]
    pub budget_share: u64,
    #[serde(default)]
    pub code: u32,
    #[serde(default)]
    pub flags: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentStepOutcome {
    pub agent_id: String,
    pub status: u16,
    pub actions: Vec<AgentAction>,
    pub input_digest: String,
    pub step_digest: String,
    pub state_digest: String,
}

/// Agents that exist without owning a component (design §1.2). Records are kept
/// per identity, so `chatbot` is that identity's own chatbot.
pub fn builtin_agents() -> Vec<(AgentRecord, AgentVersion)> {
    let now = chrono::Utc::now().timestamp_millis();
    [
        (
            "malkovich",
            "control_plane",
            "Lasting control_plane agent without an owned component.",
        ),
        (
            "researcher",
            "researcher",
            "Lasting researcher agent without an owned component.",
        ),
        (
            "builder",
            "builder",
            "Compiles, tests, lints and runs the build line in its own clone.",
        ),
        (
            "tester",
            "builder",
            "Tests and lints what changed while the server is idle, and reports what got worse.",
        ),
        (
            "search",
            "builder",
            "Finds what is known: chooses the sources for a question and follows their links.",
        ),
        (
            "chatbot",
            "chatbot",
            "The identity's own chatbot. It thinks, decides, answers and owns design.",
        ),
    ]
    .into_iter()
    .map(|(id, role, purpose)| {
        let mut definition = AgentDefinition {
            agent_id: id.to_owned(),
            version: 1,
            content_digest: String::new(),
            name: id.to_owned(),
            purpose: purpose.to_owned(),
            status: crate::recipes::RecipeStatus::Enabled,
            components: Vec::new(),
            neighbours: Vec::new(),
            source_refs: vec![SourceRef {
                source_id: format!("native:builtin:{id}"),
                revision: "1".to_owned(),
                content_digest: crate::recipes::digest(&(id, role)).unwrap_or_default(),
                trust: "native_builtin".to_owned(),
                access_scope: "catalog_visible".to_owned(),
            }],
            piece_refs: Vec::new(),
            input_contract: serde_json::json!({"type":"object"}),
            output_contract: serde_json::json!({"type":"object"}),
            execution_role_id: Some(role.to_owned()),
            required_operations: Vec::new(),
            origin: AgentOrigin::Seed,
        };
        if definition.seal().is_err() {
            definition.content_digest = "0".repeat(64);
        }
        let record = AgentRecord {
            agent_id: id.to_owned(),
            components: Vec::new(),
            role: role.to_owned(),
            status: AgentStatus::Active,
            definition_version: 1,
            step_digest: None,
            previous_step_digest: None,
            revision: 1,
            results: MeasuredResults::default(),
            origin: AgentOriginRecord {
                kind: AgentOrigin::Seed,
                detail: Some("built-in role agent".to_owned()),
            },
            held_version: None,
            open_request_count: 0,
            notes_revision: 0,
            notes: Vec::new(),
            next_message_sequence: 1,
            next_activity_sequence: 1,
            step_goals: None,
            last_input_digest: None,
            last_actions: Vec::new(),
            updated_at_unix_ms: now,
        };
        let version = AgentVersion::from_definition(&definition, None, "initial built-in");
        (record, version)
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_agents_are_valid_and_working_ones_share_the_builder_container() {
        let agents = builtin_agents();
        for (agent, version) in &agents {
            agent.validate().unwrap();
            assert_eq!(version.version, 1);
        }
        let role = |id: &str| {
            agents
                .iter()
                .find(|(agent, _)| agent.agent_id == id)
                .map(|(agent, _)| agent.role.as_str())
        };
        assert_eq!(role("builder"), Some("builder"));
        assert_eq!(role("search"), Some("builder"));
        assert_eq!(role("chatbot"), Some("chatbot"));
    }
}
