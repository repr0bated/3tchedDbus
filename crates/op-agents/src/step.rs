//! Fixed-buffer interface between the host and an agent's Zerolang step.
//!
//! All arithmetic in this module is explicit little-endian, bounded and
//! checked. Handles are one-based positions in the facts table and are valid
//! only for the one call that produced the table. The step sees only numeric
//! codes and handles; names, text, credentials and authority stay in the host.
use crate::agent::{AgentAction, AgentActionKind};
use crate::recipes::RunBudget;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const STEP_FORM_VERSION: u16 = 1;
pub const STATE_BYTES: usize = 16 * 1024;
pub const MESSAGE_BYTES: usize = 1024;
pub const FACTS_BYTES: usize = 32 * 1024;
pub const OUT_STATE_BYTES: usize = 16 * 1024;
pub const OUT_ACTIONS_BYTES: usize = 4096;
pub const ACTION_BYTES: usize = 64;
pub const MAX_ACTIONS: usize = 64;
pub const MAX_FACT_ENTRIES: usize = 256;
pub const FACTS_HEADER_BYTES: usize = 128;
pub const FACT_ENTRY_BYTES: usize = 64;
pub const STATE_HEADER_BYTES: usize = 32;
pub const MAX_STEP_SOURCE_BYTES: usize = 64 * 1024;

pub const STATUS_DONE: u16 = 0;
pub const STATUS_NEEDS_REVIEW: u16 = 1;
pub const STATUS_STATE_FORM_UNKNOWN: u16 = 2;

// Fact entry kinds.
pub const FACT_AGENT: u16 = 1;
pub const FACT_OPERATION: u16 = 2;
pub const FACT_WORKSTACK: u16 = 3;
pub const FACT_READY_NODE: u16 = 4;
pub const FACT_SCORE: u16 = 5;
pub const FACT_BUDGET: u16 = 6;
pub const FACT_RESULT: u16 = 7;
pub const FACT_NEIGHBOUR: u16 = 8;
pub const FACT_COMPONENT: u16 = 9;
pub const FACT_TEXT_REF: u16 = 10;
pub const FACT_EVIDENCE: u16 = 11;
pub const FACT_REVIEW: u16 = 12;
pub const FACT_WORKFLOW: u16 = 13;
pub const FACT_COORDINATION: u16 = 14;
pub const FACT_SEQUENCE: u16 = 15;
pub const MAX_AGENT_REQUESTS: u32 = 10;

// Fact flags.
pub const FACT_FLAG_OWNED: u16 = 1 << 0;
pub const FACT_FLAG_ALLOWED: u16 = 1 << 1;
pub const FACT_FLAG_UNKNOWN_EFFECT: u16 = 1 << 2;
pub const FACT_FLAG_EVIDENCE_SATISFIED: u16 = 1 << 3;
pub const FACT_FLAG_HAS_RECEIPT: u16 = 1 << 4;
pub const FACT_FLAG_READ_ONLY: u16 = 1 << 5;
pub const FACT_FLAG_REQUESTED: u16 = 1 << 6;
pub const FACT_FLAG_DEADLINE_MISSED: u16 = 1 << 7;
pub const FACT_FLAG_NEEDS_STUDY: u16 = 1 << 8;
pub const FACT_FLAG_UNKNOWN_OPERATION: u16 = 1 << 9;
/// The row's numbers were measured; without it they are unknown, not zero.
pub const FACT_FLAG_MEASURED: u16 = 1 << 10;
pub const FACT_FLAG_SLOTS: u16 = 1 << 11;
pub const FACT_FLAG_AVERAGE_COST: u16 = 1 << 12;
pub const FACT_FLAG_QUOTE: u16 = 1 << 13;
pub const FACT_FLAG_RETRY_ALLOWED: u16 = 1 << 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AgentHealth {
    Unknown = 0,
    Healthy = 1,
    Degraded = 2,
    Unhealthy = 3,
}

/// Only these closed codes cross into a step. An error is not itself proof
/// that a retry is safe: only a refused, undispatched question can be offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u16)]
pub enum QuestionError {
    Busy = 1,
    RateLimited = 2,
    Unavailable = 3,
    Denied = 4,
    InvalidRequest = 5,
    Deadline = 6,
    Failed = 7,
    OutcomeUnknown = 8,
}

// Message flags.
pub const MSG_FLAG_READ: u16 = 1 << 0;
pub const MSG_FLAG_EVIDENCE_SATISFIED: u16 = 1 << 1;
pub const MSG_FLAG_HAS_RECEIPT: u16 = 1 << 2;
pub const MSG_FLAG_NEEDS_STUDY: u16 = 1 << 3;
pub const MSG_FLAG_OWNED_COMPONENT: u16 = 1 << 4;
pub const MSG_FLAG_DEADLINE_MISSED: u16 = 1 << 5;

// Action flags.
pub const ACTION_FLAG_MISSING_EVIDENCE: u16 = 1 << 0;
pub const ACTION_FLAG_READ_ONLY: u16 = 1 << 1;
pub const ACTION_FLAG_NEEDS_STUDY: u16 = 1 << 2;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum StepError {
    #[error("step buffer has the wrong length: {0}")]
    Length(&'static str),
    #[error("unsupported step form version {0}")]
    FormVersion(u16),
    #[error("step buffer has non-zero unused bytes at {0}")]
    UnusedBytes(&'static str),
    #[error("step answer status {0} is not supported")]
    BadStatus(u16),
    #[error("step answer is missing an action count/termination")]
    MalformedActions,
    #[error("action names handle {handle} that was not offered")]
    UnofferedHandle { handle: u32 },
    #[error("action {action:?} is not allowed for handle kind {kind}")]
    WrongHandleKind { action: AgentActionKind, kind: u16 },
    #[error("action {0:?} lacks its required target handle")]
    MissingTarget(AgentActionKind),
    #[error("scope {requested:#x} widens the allowed mask {allowed:#x}")]
    ScopeWidening { requested: u32, allowed: u32 },
    #[error("action budget shares exceed the remaining budget")]
    BudgetExceeded,
    #[error("action repeats an operation whose outcome is unknown")]
    UnknownEffectRepeat,
    #[error("action names a forbidden grant, elevation or binding method")]
    ForbiddenMethod,
    #[error("finish action is missing required evidence")]
    FinishWithoutEvidence,
    #[error("action violates host policy: {0}")]
    Policy(&'static str),
    #[error("state form unknown")]
    StateFormUnknown,
}

fn read_u16(buf: &[u8], off: usize) -> Result<u16, StepError> {
    buf.get(off..off + 2)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map(u16::from_le_bytes)
        .ok_or(StepError::Length("u16"))
}
fn read_u32(buf: &[u8], off: usize) -> Result<u32, StepError> {
    buf.get(off..off + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes)
        .ok_or(StepError::Length("u32"))
}
fn read_u64(buf: &[u8], off: usize) -> Result<u64, StepError> {
    buf.get(off..off + 8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_le_bytes)
        .ok_or(StepError::Length("u64"))
}
fn read_i64(buf: &[u8], off: usize) -> Result<i64, StepError> {
    buf.get(off..off + 8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(i64::from_le_bytes)
        .ok_or(StepError::Length("i64"))
}
fn write_u16(buf: &mut [u8], off: usize, value: u16) {
    if let Some(slice) = buf.get_mut(off..off + 2) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}
fn write_u32(buf: &mut [u8], off: usize, value: u32) {
    if let Some(slice) = buf.get_mut(off..off + 4) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}
fn write_u64(buf: &mut [u8], off: usize, value: u64) {
    if let Some(slice) = buf.get_mut(off..off + 8) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}
fn write_i64(buf: &mut [u8], off: usize, value: i64) {
    if let Some(slice) = buf.get_mut(off..off + 8) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}
fn ensure_zero(buf: &[u8], start: usize, end: usize, label: &'static str) -> Result<(), StepError> {
    if buf
        .get(start..end)
        .ok_or(StepError::Length(label))?
        .iter()
        .any(|b| *b != 0)
    {
        return Err(StepError::UnusedBytes(label));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepState {
    pub form_version: u16,
    pub flags: u16,
    pub steps_served: u32,
    pub open_requests: u32,
    pub last_workstack_handle: u32,
    pub last_message_sequence: u64,
    pub body: Vec<u8>,
}

impl Default for StepState {
    fn default() -> Self {
        Self {
            form_version: STEP_FORM_VERSION,
            flags: 0,
            steps_served: 0,
            open_requests: 0,
            last_workstack_handle: 0,
            last_message_sequence: 0,
            body: vec![0; STATE_BYTES - STATE_HEADER_BYTES],
        }
    }
}

impl StepState {
    pub fn validate(&self) -> Result<(), StepError> {
        if self.form_version != STEP_FORM_VERSION {
            return Err(StepError::FormVersion(self.form_version));
        }
        if self.body.len() != STATE_BYTES - STATE_HEADER_BYTES {
            return Err(StepError::Length("state body"));
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<[u8; STATE_BYTES], StepError> {
        self.validate()?;
        let mut out = [0u8; STATE_BYTES];
        write_u16(&mut out, 0, self.form_version);
        write_u16(&mut out, 2, self.flags);
        write_u32(&mut out, 4, self.steps_served);
        write_u32(&mut out, 8, self.open_requests);
        write_u32(&mut out, 12, self.last_workstack_handle);
        write_u64(&mut out, 16, self.last_message_sequence);
        out[24..32].copy_from_slice(&[0; 8]);
        out[STATE_HEADER_BYTES..].copy_from_slice(&self.body);
        Ok(out)
    }
    pub fn decode(buf: &[u8]) -> Result<Self, StepError> {
        if buf.len() != STATE_BYTES {
            return Err(StepError::Length("state"));
        }
        let form_version = read_u16(buf, 0)?;
        if form_version != STEP_FORM_VERSION {
            return Err(StepError::FormVersion(form_version));
        }
        ensure_zero(buf, 24, 32, "state reserved header")?;
        Ok(Self {
            form_version,
            flags: read_u16(buf, 2)?,
            steps_served: read_u32(buf, 4)?,
            open_requests: read_u32(buf, 8)?,
            last_workstack_handle: read_u32(buf, 12)?,
            last_message_sequence: read_u64(buf, 16)?,
            body: buf[STATE_HEADER_BYTES..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepMessage {
    pub form_version: u16,
    /// Closed code from `AgentMessageKind::code`.
    pub kind_code: u16,
    pub flags: u16,
    pub depth: u8,
    pub sender_handle: u32,
    pub workstack_handle: u32,
    pub root_handle: u32,
    pub sequence: u64,
    pub budget_cost_microunits: u64,
    pub budget_tool_calls: u32,
    pub budget_transitions: u32,
    pub deadline_unix_ms: i64,
    pub evidence_mask: u32,
    pub scope_mask: u32,
}

impl Default for StepMessage {
    fn default() -> Self {
        Self {
            form_version: STEP_FORM_VERSION,
            kind_code: 0,
            flags: 0,
            depth: 0,
            sender_handle: 0,
            workstack_handle: 0,
            root_handle: 0,
            sequence: 0,
            budget_cost_microunits: 0,
            budget_tool_calls: 0,
            budget_transitions: 0,
            deadline_unix_ms: 0,
            evidence_mask: 0,
            scope_mask: 0,
        }
    }
}

impl StepMessage {
    pub fn encode(&self) -> Result<[u8; MESSAGE_BYTES], StepError> {
        if self.form_version != STEP_FORM_VERSION {
            return Err(StepError::FormVersion(self.form_version));
        }
        let mut out = [0u8; MESSAGE_BYTES];
        write_u16(&mut out, 0, self.form_version);
        write_u16(&mut out, 2, self.kind_code);
        write_u16(&mut out, 4, self.flags);
        out[6] = self.depth;
        out[7] = 0;
        write_u32(&mut out, 8, self.sender_handle);
        write_u32(&mut out, 12, self.workstack_handle);
        write_u32(&mut out, 16, self.root_handle);
        write_u64(&mut out, 20, self.sequence);
        write_u64(&mut out, 28, self.budget_cost_microunits);
        write_u32(&mut out, 36, self.budget_tool_calls);
        write_u32(&mut out, 40, self.budget_transitions);
        write_i64(&mut out, 44, self.deadline_unix_ms);
        write_u32(&mut out, 52, self.evidence_mask);
        write_u32(&mut out, 56, self.scope_mask);
        write_u32(&mut out, 60, 0);
        Ok(out)
    }
    pub fn decode(buf: &[u8]) -> Result<Self, StepError> {
        if buf.len() != MESSAGE_BYTES {
            return Err(StepError::Length("message"));
        }
        let form_version = read_u16(buf, 0)?;
        if form_version != STEP_FORM_VERSION {
            return Err(StepError::FormVersion(form_version));
        }
        ensure_zero(buf, 7, 8, "message reserved depth byte")?;
        ensure_zero(buf, 60, MESSAGE_BYTES, "message tail")?;
        Ok(Self {
            form_version,
            kind_code: read_u16(buf, 2)?,
            flags: read_u16(buf, 4)?,
            depth: *buf.get(6).ok_or(StepError::Length("message"))?,
            sender_handle: read_u32(buf, 8)?,
            workstack_handle: read_u32(buf, 12)?,
            root_handle: read_u32(buf, 16)?,
            sequence: read_u64(buf, 20)?,
            budget_cost_microunits: read_u64(buf, 28)?,
            budget_tool_calls: read_u32(buf, 36)?,
            budget_transitions: read_u32(buf, 40)?,
            deadline_unix_ms: read_i64(buf, 44)?,
            evidence_mask: read_u32(buf, 52)?,
            scope_mask: read_u32(buf, 56)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FactEntry {
    pub kind: u16,
    pub flags: u16,
    pub id: u32,
    pub value1: i64,
    pub value2: i64,
    pub value3: i64,
    pub count: u32,
    pub depth: u32,
    pub reference: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepFacts {
    pub form_version: u16,
    pub flags: u32,
    pub now_unix_ms: i64,
    pub budget_cost_remaining: u64,
    pub budget_tool_calls_remaining: u32,
    pub budget_transitions_remaining: u32,
    pub budget_context_bytes: u32,
    pub budget_output_tokens: u32,
    pub max_ask_depth: u8,
    pub current_depth: u8,
    pub scope_mask_allowed: u32,
    pub evidence_required_mask: u64,
    pub entries: Vec<FactEntry>,
}

impl Default for StepFacts {
    fn default() -> Self {
        Self {
            form_version: STEP_FORM_VERSION,
            flags: 0,
            now_unix_ms: 0,
            budget_cost_remaining: 0,
            budget_tool_calls_remaining: 0,
            budget_transitions_remaining: 0,
            budget_context_bytes: 0,
            budget_output_tokens: 0,
            max_ask_depth: 8,
            current_depth: 0,
            scope_mask_allowed: 0,
            evidence_required_mask: 0,
            entries: Vec::new(),
        }
    }
}

impl StepFacts {
    pub fn encode(&self) -> Result<[u8; FACTS_BYTES], StepError> {
        if self.form_version != STEP_FORM_VERSION {
            return Err(StepError::FormVersion(self.form_version));
        }
        if self.entries.len() > MAX_FACT_ENTRIES {
            return Err(StepError::Length("facts entries"));
        }
        let mut out = [0u8; FACTS_BYTES];
        write_u16(&mut out, 0, self.form_version);
        write_u16(&mut out, 2, self.entries.len() as u16);
        write_u32(&mut out, 4, self.flags);
        write_i64(&mut out, 8, self.now_unix_ms);
        write_u64(&mut out, 16, self.budget_cost_remaining);
        write_u32(&mut out, 24, self.budget_tool_calls_remaining);
        write_u32(&mut out, 28, self.budget_transitions_remaining);
        write_u32(&mut out, 32, self.budget_context_bytes);
        write_u32(&mut out, 36, self.budget_output_tokens);
        out[40] = self.max_ask_depth;
        out[41] = self.current_depth;
        write_u32(&mut out, 44, self.scope_mask_allowed);
        write_u64(&mut out, 48, self.evidence_required_mask);
        for (index, entry) in self.entries.iter().enumerate() {
            let base = FACTS_HEADER_BYTES + index * FACT_ENTRY_BYTES;
            write_u16(&mut out, base, entry.kind);
            write_u16(&mut out, base + 2, entry.flags);
            write_u32(&mut out, base + 4, entry.id);
            write_i64(&mut out, base + 8, entry.value1);
            write_i64(&mut out, base + 16, entry.value2);
            write_i64(&mut out, base + 24, entry.value3);
            write_u32(&mut out, base + 32, entry.count);
            write_u32(&mut out, base + 36, entry.depth);
            write_u64(&mut out, base + 40, entry.reference);
            // bytes base+48..base+64 stay zero.
        }
        Ok(out)
    }
    pub fn decode(buf: &[u8]) -> Result<Self, StepError> {
        if buf.len() != FACTS_BYTES {
            return Err(StepError::Length("facts"));
        }
        let form_version = read_u16(buf, 0)?;
        if form_version != STEP_FORM_VERSION {
            return Err(StepError::FormVersion(form_version));
        }
        let count = usize::from(read_u16(buf, 2)?);
        if count > MAX_FACT_ENTRIES {
            return Err(StepError::Length("facts entry count"));
        }
        let used = FACTS_HEADER_BYTES + count * FACT_ENTRY_BYTES;
        ensure_zero(buf, 42, 44, "facts header reserved")?;
        ensure_zero(buf, 56, FACTS_HEADER_BYTES, "facts header tail")?;
        ensure_zero(buf, used, FACTS_BYTES, "facts unused tail")?;
        let mut entries = Vec::with_capacity(count);
        for index in 0..count {
            let base = FACTS_HEADER_BYTES + index * FACT_ENTRY_BYTES;
            ensure_zero(buf, base + 48, base + 64, "fact entry reserved")?;
            entries.push(FactEntry {
                kind: read_u16(buf, base)?,
                flags: read_u16(buf, base + 2)?,
                id: read_u32(buf, base + 4)?,
                value1: read_i64(buf, base + 8)?,
                value2: read_i64(buf, base + 16)?,
                value3: read_i64(buf, base + 24)?,
                count: read_u32(buf, base + 32)?,
                depth: read_u32(buf, base + 36)?,
                reference: read_u64(buf, base + 40)?,
            });
        }
        Ok(Self {
            form_version,
            flags: read_u32(buf, 4)?,
            now_unix_ms: read_i64(buf, 8)?,
            budget_cost_remaining: read_u64(buf, 16)?,
            budget_tool_calls_remaining: read_u32(buf, 24)?,
            budget_transitions_remaining: read_u32(buf, 28)?,
            budget_context_bytes: read_u32(buf, 32)?,
            budget_output_tokens: read_u32(buf, 36)?,
            max_ask_depth: *buf.get(40).ok_or(StepError::Length("facts"))?,
            current_depth: *buf.get(41).ok_or(StepError::Length("facts"))?,
            scope_mask_allowed: read_u32(buf, 44)?,
            evidence_required_mask: read_u64(buf, 48)?,
            entries,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepAction {
    pub kind: AgentActionKind,
    pub flags: u16,
    pub target: u32,
    pub secondary: u32,
    pub tertiary: u32,
    pub budget_share: u64,
    pub budget_cost: u64,
    pub tool_calls: u32,
    pub code: u32,
    pub deadline_unix_ms: i64,
    pub evidence_mask: u32,
    pub scope_mask: u32,
}

impl Default for StepAction {
    fn default() -> Self {
        Self {
            kind: AgentActionKind::Finish,
            flags: 0,
            target: 0,
            secondary: 0,
            tertiary: 0,
            budget_share: 0,
            budget_cost: 0,
            tool_calls: 0,
            code: 0,
            deadline_unix_ms: 0,
            evidence_mask: 0,
            scope_mask: 0,
        }
    }
}
impl StepAction {
    fn is_empty(&self) -> bool {
        self.flags == 0
            && self.target == 0
            && self.secondary == 0
            && self.tertiary == 0
            && self.budget_share == 0
            && self.budget_cost == 0
            && self.tool_calls == 0
            && self.code == 0
            && self.deadline_unix_ms == 0
            && self.evidence_mask == 0
            && self.scope_mask == 0
    }
    fn encode_into(&self, buf: &mut [u8]) {
        write_u16(buf, 0, self.kind.code());
        write_u16(buf, 2, self.flags);
        write_u32(buf, 4, self.target);
        write_u32(buf, 8, self.secondary);
        write_u32(buf, 12, self.tertiary);
        write_u64(buf, 16, self.budget_share);
        write_u64(buf, 24, self.budget_cost);
        write_u32(buf, 32, self.tool_calls);
        write_u32(buf, 36, self.code);
        write_i64(buf, 40, self.deadline_unix_ms);
        write_u32(buf, 48, self.evidence_mask);
        write_u32(buf, 52, self.scope_mask);
        write_u64(buf, 56, 0);
    }
}

/// Encode up to 64 actions; trailing slots stay zero.
pub fn encode_actions(actions: &[StepAction]) -> Result<[u8; OUT_ACTIONS_BYTES], StepError> {
    if actions.len() > MAX_ACTIONS {
        return Err(StepError::Length("actions count"));
    }
    let mut out = [0u8; OUT_ACTIONS_BYTES];
    for (index, action) in actions.iter().enumerate() {
        let base = index * ACTION_BYTES;
        action.encode_into(&mut out[base..base + ACTION_BYTES]);
    }
    Ok(out)
}

pub fn decode_actions(buf: &[u8]) -> Result<Vec<StepAction>, StepError> {
    if buf.len() != OUT_ACTIONS_BYTES {
        return Err(StepError::Length("actions"));
    }
    let mut actions = Vec::new();
    let mut ended = false;
    for index in 0..MAX_ACTIONS {
        let base = index * ACTION_BYTES;
        let code = read_u16(buf, base)?;
        let reserved = read_u64(buf, base + 56)?;
        if reserved != 0 {
            return Err(StepError::UnusedBytes("action reserved"));
        }
        if code == 0 {
            if buf[base..base + ACTION_BYTES].iter().any(|b| *b != 0) {
                return Err(StepError::MalformedActions);
            }
            ended = true;
            continue;
        }
        if ended {
            return Err(StepError::MalformedActions);
        }
        let kind = AgentActionKind::from_code(code).ok_or(StepError::MalformedActions)?;
        actions.push(StepAction {
            kind,
            flags: read_u16(buf, base + 2)?,
            target: read_u32(buf, base + 4)?,
            secondary: read_u32(buf, base + 8)?,
            tertiary: read_u32(buf, base + 12)?,
            budget_share: read_u64(buf, base + 16)?,
            budget_cost: read_u64(buf, base + 24)?,
            tool_calls: read_u32(buf, base + 32)?,
            code: read_u32(buf, base + 36)?,
            deadline_unix_ms: read_i64(buf, base + 40)?,
            evidence_mask: read_u32(buf, base + 48)?,
            scope_mask: read_u32(buf, base + 52)?,
        });
    }
    Ok(actions)
}

/// Host-side mapping for each handle's opaque numeric position. It never leaves
/// the bridge/controller process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactBinding {
    Agent {
        agent_id: String,
        allowed: bool,
        owned: bool,
    },
    Operation {
        plugin_id: String,
        method: String,
        schema_hash: String,
        required_capability: String,
        unknown_effect: bool,
        arguments_ref: Option<String>,
    },
    Workstack {
        workstack_id: String,
    },
    Component {
        component_id: String,
        owned: bool,
    },
    ReadyNode {
        workflow_id: String,
        node_id: String,
    },
    Score {
        candidate_agent_id: String,
        value: i64,
    },
    Result {
        result_ref: String,
        satisfied: bool,
    },
    Evidence {
        reference: String,
        satisfied: bool,
    },
    TextRef {
        reference: String,
    },
    Neighbour {
        component_id: String,
    },
    Review {
        reference: String,
    },
    Workflow {
        workflow_id: String,
    },
    Budget,
    Coordination,
    Sequence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedFacts {
    pub facts: StepFacts,
    pub bindings: Vec<FactBinding>,
}

impl OrderedFacts {
    pub fn binding(&self, handle: u32) -> Option<&FactBinding> {
        if handle == 0 {
            return None;
        }
        self.bindings.get(handle as usize - 1)
    }
    pub fn entry(&self, handle: u32) -> Option<&FactEntry> {
        if handle == 0 {
            return None;
        }
        self.facts.entries.get(handle as usize - 1)
    }
}

/// Reject a method that could change grants, elevation or container bindings.
/// Such operations are never offered to any step, Malkovich's included.
pub fn is_forbidden_authority_method(plugin_id: &str, method: &str) -> bool {
    matches!(plugin_id, "elevation" | "execution_delegation")
        || method == "change_grant"
        || method.starts_with("bind_")
        || method.starts_with("revoke_")
        || method.contains("grant")
        || method.contains("elevation")
        || method.contains("binding")
}

#[derive(Debug, Clone)]
pub struct FactsBuilder {
    facts: StepFacts,
    bindings: Vec<FactBinding>,
}

impl FactsBuilder {
    pub fn new(now_unix_ms: i64, budget: &RunBudget, remaining_cost: u64) -> Self {
        Self {
            facts: StepFacts {
                form_version: STEP_FORM_VERSION,
                now_unix_ms,
                budget_cost_remaining: remaining_cost.min(budget.max_cost_microunits),
                budget_tool_calls_remaining: budget.max_tool_calls,
                budget_transitions_remaining: budget.max_transitions,
                budget_context_bytes: u32::try_from(budget.max_context_bytes.min(u32::MAX as u64))
                    .unwrap_or(u32::MAX),
                budget_output_tokens: budget.max_output_tokens,
                max_ask_depth: crate::agent::MAX_ASK_DEPTH,
                ..StepFacts::default()
            },
            bindings: Vec::new(),
        }
    }

    pub fn set_depth(&mut self, depth: u8) {
        self.facts.current_depth = depth;
    }

    pub fn set_scope_mask(&mut self, mask: u32) {
        self.facts.scope_mask_allowed = mask;
    }

    pub fn set_evidence_required(&mut self, mask: u64) {
        self.facts.evidence_required_mask = mask;
    }

    fn push(&mut self, kind: u16, flags: u16, mut entry: FactEntry, binding: FactBinding) -> Result<u32, StepError> {
        if self.bindings.len() >= MAX_FACT_ENTRIES {
            return Err(StepError::Length("facts capacity"));
        }
        entry.kind = kind;
        entry.flags |= flags;
        entry.id = self.bindings.len() as u32 + 1;
        self.facts.entries.push(entry);
        self.bindings.push(binding);
        Ok(self.bindings.len() as u32)
    }

    /// `standing` is what is known of its results: failures in a row, and
    /// seconds since the last one. Without it the row is not marked measured.
    pub fn offer_agent(
        &mut self,
        agent_id: impl Into<String>,
        allowed: bool,
        owned: bool,
        standing: Option<(u32, u32)>,
    ) -> Result<u32, StepError> {
        let agent_id = agent_id.into();
        let mut flags = 0;
        if allowed {
            flags |= FACT_FLAG_ALLOWED;
        }
        if owned {
            flags |= FACT_FLAG_OWNED;
        }
        if standing.is_some() {
            flags |= FACT_FLAG_MEASURED;
        }
        let (failures, since) = standing.unwrap_or_default();
        self.push(
            FACT_AGENT,
            flags,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: failures.into(),
                value2: since.into(),
                value3: 0,
                count: 0,
                depth: 0,
                reference: 0,
            },
            FactBinding::Agent {
                agent_id,
                allowed,
                owned,
            },
        )
    }

    /// Health is an observation, not admission. Trial status and capacity
    /// independently narrow the allowed bit even when the quote is zero.
    pub fn offer_agent_status(
        &mut self,
        agent: &crate::agent::AgentRecord,
        progress: &crate::improvement::StepProgress,
        quote: Option<u64>,
    ) -> Result<u32, StepError> {
        let now = self.facts.now_unix_ms;
        let results = &progress.results;
        let failed = progress.failures_in_a_row;
        let health = if progress.on_trial() {
            AgentHealth::Unhealthy
        } else if failed != 0 {
            AgentHealth::Degraded
        } else if results.finished_requests != 0 || results.reviews_asked != 0 {
            AgentHealth::Healthy
        } else {
            AgentHealth::Unknown
        };
        let slots = MAX_AGENT_REQUESTS.saturating_sub(agent.open_request_count);
        let allowed = agent.accepts_new_messages()
            && progress.takes_requests(now)
            && slots > 0
            && (!progress.on_trial() || agent.open_request_count == 0);
        let standing = (health != AgentHealth::Unknown).then(|| {
            let since = now.saturating_sub(progress.last_failure_unix_ms).max(0) / 1000;
            (failed, u32::try_from(since).unwrap_or(u32::MAX))
        });
        let handle = self.offer_agent(&agent.agent_id, allowed, false, standing)?;
        let row = &mut self.facts.entries[handle as usize - 1];
        row.depth = health as u32;
        row.flags |= FACT_FLAG_SLOTS;
        row.count = if !allowed { 0 } else if progress.on_trial() { 1 } else { slots };
        if progress.cost_samples != 0 && agent.agent_id != "search" {
            row.flags |= FACT_FLAG_AVERAGE_COST;
            row.reference = results.average_cost_microunits;
        }
        if let Some(cost) = quote {
            row.value3 = i64::try_from(cost).map_err(|_| StepError::BudgetExceeded)?;
            row.flags |= FACT_FLAG_QUOTE;
        }
        Ok(handle)
    }

    pub fn offer_succession(&mut self, agent_id: String, split: bool) -> Result<u32, StepError> {
        let handle = self.offer_agent(agent_id, false, true, None)?;
        let row = &mut self.facts.entries[handle as usize - 1];
        row.flags |= FACT_FLAG_MEASURED;
        row.value3 = if split { 9 } else { 10 };
        Ok(handle)
    }

    pub fn observe_component(&mut self, component_id: &str, requests: u32, studied: u32) {
        for (binding, row) in self.bindings.iter().zip(&mut self.facts.entries) {
            if matches!(binding, FactBinding::Component { component_id: id, owned: true } if id == component_id) {
                row.flags |= FACT_FLAG_MEASURED;
                row.count = requests;
                row.value3 = studied.into();
            }
        }
    }

    pub fn offer_sequence(
        &mut self, length: u32, uses: u32, age_seconds: u32, study_count: u32, historical_reads: u32,
    ) -> Result<u32, StepError> {
        self.push(FACT_SEQUENCE, FACT_FLAG_MEASURED, FactEntry {
            kind: 0, flags: 0, id: 0, value1: age_seconds.into(), value2: study_count.into(),
            value3: historical_reads.into(), count: uses, depth: length, reference: 0,
        }, FactBinding::Sequence)
    }

    pub fn offer_skill(&mut self, reference: String, priority: i32, ordinal: u32) -> Result<u32, StepError> {
        let handle = self.offer_text_ref(reference)?;
        let row = &mut self.facts.entries[handle as usize - 1];
        row.value1 = priority.into();
        row.value2 = ordinal.into();
        Ok(handle)
    }

    pub fn offer_coordination(
        &mut self,
        group: &crate::orchestration::Coordination,
        asked: u32,
        received: u32,
        matching: u32,
    ) -> Result<u32, StepError> {
        use crate::orchestration::CoordinationStrategy::*;
        let total = group.agents.len() as u32;
        let (mode, threshold) = match group.strategy {
            InTurn => (1, total),
            SideBySide => (2, total),
            FirstGood => (3, 1),
            Pipeline => (4, total),
            Vote { threshold } => (5, threshold),
            Unanimous => (6, total),
        };
        self.push(FACT_COORDINATION, FACT_FLAG_MEASURED, FactEntry {
            kind: 0, flags: 0, id: 0, value1: mode, value2: threshold.into(),
            value3: matching.into(), count: total, depth: received, reference: asked.into(),
        }, FactBinding::Coordination)
    }

    /// The class code is local to this group; no answer bytes cross the ABI.
    pub fn offer_vote(&mut self, reference: &str, class: u32) -> Result<u32, StepError> {
        let handle = self.offer_result(reference, true)?;
        let row = &mut self.facts.entries[handle as usize - 1];
        row.flags |= FACT_FLAG_MEASURED;
        row.value1 = class.into();
        Ok(handle)
    }

    pub fn offer_question_error(
        &mut self,
        reference: &str,
        code: QuestionError,
        attempt: u32,
        refused_before_dispatch: bool,
        deadline: i64,
    ) -> Result<u32, StepError> {
        let handle = self.offer_result(reference, false)?;
        let row = &mut self.facts.entries[handle as usize - 1];
        row.flags |= FACT_FLAG_MEASURED;
        row.value1 = code as i64;
        row.count = attempt;
        row.value3 = deadline;
        if code == QuestionError::OutcomeUnknown {
            row.flags |= FACT_FLAG_UNKNOWN_EFFECT;
        } else if refused_before_dispatch && (1..=2).contains(&attempt)
            && matches!(code, QuestionError::Busy | QuestionError::RateLimited | QuestionError::Unavailable)
        {
            let earliest = self.facts.now_unix_ms.saturating_add(100 << (attempt - 1));
            if earliest < deadline {
                row.flags |= FACT_FLAG_RETRY_ALLOWED | FACT_FLAG_READ_ONLY;
                row.value2 = earliest;
            }
        }
        Ok(handle)
    }

    pub fn offer_operation(
        &mut self,
        plugin_id: impl Into<String>,
        method: impl Into<String>,
        schema_hash: impl Into<String>,
        required_capability: impl Into<String>,
        allowed: bool,
        owned_or_requested: bool,
        unknown_effect: bool,
    ) -> Result<u32, StepError> {
        let plugin_id = plugin_id.into();
        let method = method.into();
        if is_forbidden_authority_method(&plugin_id, &method) {
            return Err(StepError::ForbiddenMethod);
        }
        let mut flags = 0;
        if allowed {
            flags |= FACT_FLAG_ALLOWED;
        }
        if owned_or_requested {
            flags |= FACT_FLAG_OWNED | FACT_FLAG_REQUESTED;
        }
        if unknown_effect {
            flags |= FACT_FLAG_UNKNOWN_EFFECT | FACT_FLAG_UNKNOWN_OPERATION;
        }
        self.push(
            FACT_OPERATION,
            flags,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: 0,
                value2: 0,
                value3: 0,
                count: 0,
                depth: 0,
                reference: 0,
            },
            FactBinding::Operation {
                plugin_id,
                method,
                schema_hash: schema_hash.into(),
                required_capability: required_capability.into(),
                unknown_effect,
                arguments_ref: None,
            },
        )
    }

    pub fn offer_workstack(
        &mut self,
        workstack_id: impl Into<String>,
        deadline_unix_ms: i64,
        deadline_missed: bool,
        needs_study: bool,
        shared_count: u32,
    ) -> Result<u32, StepError> {
        let mut flags = 0;
        if deadline_missed {
            flags |= FACT_FLAG_DEADLINE_MISSED;
        }
        if needs_study {
            flags |= FACT_FLAG_NEEDS_STUDY;
        }
        self.push(
            FACT_WORKSTACK,
            flags,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: deadline_unix_ms,
                value2: i64::from(shared_count.min(crate::agent::MAX_ASKS_PER_ROOT)),
                value3: i64::from(deadline_missed),
                count: shared_count,
                depth: 0,
                reference: 0,
            },
            FactBinding::Workstack {
                workstack_id: workstack_id.into(),
            },
        )
    }

    pub fn offer_component(
        &mut self,
        component_id: impl Into<String>,
        owned: bool,
        needs_study: bool,
    ) -> Result<u32, StepError> {
        let mut flags = 0;
        if owned {
            flags |= FACT_FLAG_OWNED;
        }
        if needs_study {
            flags |= FACT_FLAG_NEEDS_STUDY;
        }
        self.push(
            FACT_COMPONENT,
            flags,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: i64::from(owned),
                value2: i64::from(needs_study),
                value3: 0,
                count: 0,
                depth: 0,
                reference: 0,
            },
            FactBinding::Component {
                component_id: component_id.into(),
                owned,
            },
        )
    }

    pub fn offer_ready_node(
        &mut self,
        workflow_id: impl Into<String>,
        node_id: impl Into<String>,
    ) -> Result<u32, StepError> {
        self.push(
            FACT_READY_NODE,
            FACT_FLAG_ALLOWED,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: 0,
                value2: 0,
                value3: 0,
                count: 0,
                depth: 0,
                reference: 0,
            },
            FactBinding::ReadyNode {
                workflow_id: workflow_id.into(),
                node_id: node_id.into(),
            },
        )
    }

    pub fn offer_score(
        &mut self,
        candidate_agent_id: impl Into<String>,
        value: i64,
    ) -> Result<u32, StepError> {
        self.push(
            FACT_SCORE,
            0,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: value,
                value2: 0,
                value3: 0,
                count: 0,
                depth: 0,
                reference: 0,
            },
            FactBinding::Score {
                candidate_agent_id: candidate_agent_id.into(),
                value,
            },
        )
    }

    pub fn offer_result(
        &mut self,
        result_ref: impl Into<String>,
        satisfied: bool,
    ) -> Result<u32, StepError> {
        let flags = if satisfied {
            FACT_FLAG_EVIDENCE_SATISFIED
        } else {
            0
        };
        self.push(
            FACT_RESULT,
            flags,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: i64::from(satisfied),
                value2: 0,
                value3: 0,
                count: 0,
                depth: 0,
                reference: 0,
            },
            FactBinding::Result {
                result_ref: result_ref.into(),
                satisfied,
            },
        )
    }

    pub fn offer_evidence(
        &mut self,
        reference: impl Into<String>,
        satisfied: bool,
    ) -> Result<u32, StepError> {
        let flags = if satisfied {
            FACT_FLAG_EVIDENCE_SATISFIED
        } else {
            0
        };
        self.push(
            FACT_EVIDENCE,
            flags,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: i64::from(satisfied),
                value2: 0,
                value3: 0,
                count: 0,
                depth: 0,
                reference: 0,
            },
            FactBinding::Evidence {
                reference: reference.into(),
                satisfied,
            },
        )
    }

    pub fn offer_text_ref(&mut self, reference: impl Into<String>) -> Result<u32, StepError> {
        self.push(
            FACT_TEXT_REF,
            FACT_FLAG_READ_ONLY,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: 0,
                value2: 0,
                value3: 0,
                count: 0,
                depth: 0,
                reference: 0,
            },
            FactBinding::TextRef {
                reference: reference.into(),
            },
        )
    }

    pub fn offer_workflow(&mut self, workflow_id: impl Into<String>) -> Result<u32, StepError> {
        self.push(
            FACT_WORKFLOW,
            FACT_FLAG_ALLOWED,
            FactEntry {
                kind: 0,
                flags: 0,
                id: 0,
                value1: 0,
                value2: 0,
                value3: 0,
                count: 0,
                depth: 0,
                reference: 0,
            },
            FactBinding::Workflow {
                workflow_id: workflow_id.into(),
            },
        )
    }

    pub fn finish(self) -> OrderedFacts {
        OrderedFacts {
            facts: self.facts,
            bindings: self.bindings,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HostStepPolicy {
    pub granted_operations: BTreeSet<(String, String)>,
    pub improvement_allowed: bool,
    pub split_merge_allowed: bool,
    pub require_evidence_on_finish: bool,
}

impl Default for HostStepPolicy {
    fn default() -> Self {
        Self {
            granted_operations: BTreeSet::new(),
            improvement_allowed: false,
            split_merge_allowed: false,
            require_evidence_on_finish: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAnswer {
    pub status: u16,
    pub state: StepState,
    pub actions: Vec<StepAction>,
}

fn check_handle(ordered: &OrderedFacts, handle: u32, allow_zero: bool) -> Result<Option<&FactEntry>, StepError> {
    if handle == 0 {
        if allow_zero {
            return Ok(None);
        }
        return Err(StepError::MissingTarget(AgentActionKind::Call));
    }
    ordered
        .entry(handle)
        .map(Some)
        .ok_or(StepError::UnofferedHandle { handle })
}

pub fn validate_answer(
    out_state: &[u8],
    out_actions: &[u8],
    ordered: &OrderedFacts,
    policy: &HostStepPolicy,
) -> Result<ValidatedAnswer, StepError> {
    if out_state.len() != OUT_STATE_BYTES {
        return Err(StepError::Length("out_state"));
    }
    if out_actions.len() != OUT_ACTIONS_BYTES {
        return Err(StepError::Length("out_actions"));
    }
    let out_form = read_u16(out_state, 0)?;
    if out_form == 2 {
        return Err(StepError::StateFormUnknown);
    }
    if out_form != STEP_FORM_VERSION {
        return Err(StepError::FormVersion(out_form));
    }
    let state = StepState::decode(out_state)?;
    let actions = decode_actions(out_actions)?;
    let mut budget_total = 0u64;
    let mut tool_total = 0u32;
    let mut asked = BTreeSet::new();
    let group = ordered.facts.entries.iter().find(|row| row.kind == FACT_COORDINATION);
    if let Some(error) = ordered.facts.entries.iter().find(|row|
        row.kind == FACT_RESULT && row.flags & FACT_FLAG_MEASURED != 0 && row.value1 != 0
            && row.flags & FACT_FLAG_EVIDENCE_SATISFIED == 0)
    {
        match actions.as_slice() {
            [a] if a.kind == AgentActionKind::Review => {}
            [a] if a.kind == AgentActionKind::Wait && a.target == error.id
                && error.flags & FACT_FLAG_RETRY_ALLOWED != 0
                && error.flags & FACT_FLAG_UNKNOWN_EFFECT == 0
                && (1..=2).contains(&error.count)
                && a.deadline_unix_ms >= error.value2
                && a.deadline_unix_ms > ordered.facts.now_unix_ms
                && a.deadline_unix_ms < error.value3 => {}
            _ => return Err(StepError::Policy("invalid question retry")),
        }
    }
    for action in &actions {
        for (handle, allow_zero) in [
            (action.target, true),
            (action.secondary, true),
            (action.tertiary, true),
        ] {
            if handle != 0 {
                check_handle(ordered, handle, allow_zero)?;
            }
        }
        // No action may widen the fixed scope mask.
        if action.scope_mask & !ordered.facts.scope_mask_allowed != 0 {
            return Err(StepError::ScopeWidening {
                requested: action.scope_mask,
                allowed: ordered.facts.scope_mask_allowed,
            });
        }
        budget_total = budget_total
            .checked_add(action.budget_share)
            .and_then(|n| n.checked_add(action.budget_cost))
            .ok_or(StepError::BudgetExceeded)?;
        if budget_total > ordered.facts.budget_cost_remaining {
            return Err(StepError::BudgetExceeded);
        }
        tool_total = tool_total
            .checked_add(action.tool_calls)
            .ok_or(StepError::BudgetExceeded)?;
        if tool_total > ordered.facts.budget_tool_calls_remaining {
            return Err(StepError::BudgetExceeded);
        }
        match action.kind {
            AgentActionKind::Think => {
                if let Some(entry) = check_handle(ordered, action.target, true)? {
                    if !matches!(
                        entry.kind,
                        FACT_TEXT_REF | FACT_WORKSTACK | FACT_RESULT | FACT_REVIEW
                    ) {
                        return Err(StepError::WrongHandleKind {
                            action: action.kind,
                            kind: entry.kind,
                        });
                    }
                }
            }
            AgentActionKind::Find => {
                if action.target == 0 {
                    return Err(StepError::MissingTarget(action.kind));
                }
                let entry = check_handle(ordered, action.target, false)?
                    .ok_or(StepError::MissingTarget(action.kind))?;
                if !matches!(entry.kind, FACT_COMPONENT | FACT_TEXT_REF) {
                    return Err(StepError::WrongHandleKind {
                        action: action.kind,
                        kind: entry.kind,
                    });
                }
            }
            AgentActionKind::Ask => {
                let target = check_handle(ordered, action.target, false)?
                    .ok_or(StepError::MissingTarget(action.kind))?;
                if target.kind != FACT_AGENT || target.flags & FACT_FLAG_ALLOWED == 0 {
                    return Err(StepError::WrongHandleKind {
                        action: action.kind,
                        kind: target.kind,
                    });
                }
                if let Some(group) = group {
                    let serial = matches!(group.value1, 1 | 4);
                    if target.flags & FACT_FLAG_QUOTE == 0
                        || target.id <= group.id
                        || (serial && (target.id != group.id + 1 || actions.len() != 1
                            || group.reference != u64::from(group.depth)))
                    {
                        return Err(StepError::Policy("group ask violates its order or quote"));
                    }
                }
                if !asked.insert(action.target)
                    || target.flags & FACT_FLAG_SLOTS != 0 && target.count == 0
                    || target.flags & FACT_FLAG_QUOTE != 0 && action.budget_share < target.value3 as u64
                {
                    return Err(StepError::Policy("duplicate, full or underfunded ask"));
                }
                if action.secondary != 0 {
                    let ws = check_handle(ordered, action.secondary, false)?
                        .ok_or(StepError::MissingTarget(action.kind))?;
                    if ws.kind != FACT_WORKSTACK {
                        return Err(StepError::WrongHandleKind {
                            action: action.kind,
                            kind: ws.kind,
                        });
                    }
                }
                if ordered.facts.current_depth >= ordered.facts.max_ask_depth {
                    return Err(StepError::Policy("ask exceeds maximum depth"));
                }
            }
            AgentActionKind::Reply => {
                if let Some(entry) = check_handle(ordered, action.target, true)? {
                    if !matches!(entry.kind, FACT_AGENT | FACT_WORKSTACK | FACT_RESULT) {
                        return Err(StepError::WrongHandleKind {
                            action: action.kind,
                            kind: entry.kind,
                        });
                    }
                }
            }
            AgentActionKind::Call => {
                let target = check_handle(ordered, action.target, false)?
                    .ok_or(StepError::MissingTarget(action.kind))?;
                if target.kind != FACT_OPERATION {
                    return Err(StepError::WrongHandleKind {
                        action: action.kind,
                        kind: target.kind,
                    });
                }
                if target.flags & FACT_FLAG_ALLOWED == 0
                    || target.flags & (FACT_FLAG_OWNED | FACT_FLAG_REQUESTED) == 0
                {
                    return Err(StepError::Policy(
                        "call is not an allowed owned or requested operation",
                    ));
                }
                if target.flags & (FACT_FLAG_UNKNOWN_EFFECT | FACT_FLAG_UNKNOWN_OPERATION) != 0 {
                    return Err(StepError::UnknownEffectRepeat);
                }
                let binding = ordered
                    .binding(action.target)
                    .ok_or(StepError::UnofferedHandle { handle: action.target })?;
                let FactBinding::Operation {
                    plugin_id,
                    method,
                    unknown_effect,
                    ..
                } = binding
                else {
                    return Err(StepError::WrongHandleKind {
                        action: action.kind,
                        kind: target.kind,
                    });
                };
                if *unknown_effect || is_forbidden_authority_method(plugin_id, method) {
                    return Err(StepError::ForbiddenMethod);
                }
                if !policy.granted_operations.is_empty()
                    && !policy
                        .granted_operations
                        .contains(&(plugin_id.clone(), method.clone()))
                {
                    return Err(StepError::Policy("operation is not in the role grant set"));
                }
            }
            AgentActionKind::Run => {
                let target = check_handle(ordered, action.target, false)?
                    .ok_or(StepError::MissingTarget(action.kind))?;
                if !matches!(target.kind, FACT_READY_NODE | FACT_WORKFLOW)
                    || target.flags & FACT_FLAG_ALLOWED == 0
                    || target.flags & FACT_FLAG_UNKNOWN_EFFECT != 0
                    || actions.len() != 1
                {
                    return Err(StepError::WrongHandleKind {
                        action: action.kind,
                        kind: target.kind,
                    });
                }
            }
            AgentActionKind::Study => {
                let target = check_handle(ordered, action.target, false)?
                    .ok_or(StepError::MissingTarget(action.kind))?;
                if !matches!(target.kind, FACT_COMPONENT | FACT_WORKSTACK) {
                    return Err(StepError::WrongHandleKind {
                        action: action.kind,
                        kind: target.kind,
                    });
                }
            }
            AgentActionKind::Improve => {
                if !policy.improvement_allowed {
                    return Err(StepError::Policy("improvement is not enabled"));
                }
                let target = check_handle(ordered, action.target, false)?
                    .ok_or(StepError::MissingTarget(action.kind))?;
                if !matches!(target.kind, FACT_AGENT | FACT_WORKSTACK) {
                    return Err(StepError::WrongHandleKind {
                        action: action.kind,
                        kind: target.kind,
                    });
                }
            }
            AgentActionKind::Split | AgentActionKind::Merge => {
                if !policy.split_merge_allowed {
                    return Err(StepError::Policy("split/merge is not enabled"));
                }
                let target = check_handle(ordered, action.target, false)?
                    .ok_or(StepError::MissingTarget(action.kind))?;
                if target.kind != FACT_AGENT || actions.len() != 1
                    || target.flags & (FACT_FLAG_OWNED | FACT_FLAG_MEASURED) != (FACT_FLAG_OWNED | FACT_FLAG_MEASURED)
                    || target.value3 != i64::from(action.kind.code())
                {
                    return Err(StepError::WrongHandleKind {
                        action: action.kind,
                        kind: target.kind,
                    });
                }
            }
            AgentActionKind::Wait => {
                let target = check_handle(ordered, action.target, false)?
                    .ok_or(StepError::MissingTarget(action.kind))?;
                if target.flags & FACT_FLAG_UNKNOWN_EFFECT != 0 {
                    return Err(StepError::UnknownEffectRepeat);
                }
                if target.kind == FACT_RESULT && action.deadline_unix_ms != 0
                    && target.flags & FACT_FLAG_RETRY_ALLOWED == 0
                {
                    return Err(StepError::Policy("timed retry was not offered"));
                }
                if !matches!(
                    target.kind,
                    FACT_RESULT | FACT_WORKSTACK | FACT_EVIDENCE | FACT_REVIEW
                ) {
                    return Err(StepError::WrongHandleKind {
                        action: action.kind,
                        kind: target.kind,
                    });
                }
            }
            AgentActionKind::Review => {
                if action.code == 0 {
                    return Err(StepError::Policy("review action needs a reason code"));
                }
                if let Some(entry) = check_handle(ordered, action.target, true)? {
                    if !matches!(entry.kind, FACT_WORKSTACK | FACT_COMPONENT | FACT_AGENT) {
                        return Err(StepError::WrongHandleKind {
                            action: action.kind,
                            kind: entry.kind,
                        });
                    }
                }
            }
            AgentActionKind::Finish => {
                if policy.require_evidence_on_finish {
                    if action.evidence_mask == 0 {
                        return Err(StepError::FinishWithoutEvidence);
                    }
                    let required = u32::try_from(ordered.facts.evidence_required_mask).unwrap_or(u32::MAX);
                    if action.evidence_mask & required != required {
                        return Err(StepError::FinishWithoutEvidence);
                    }
                    let satisfied = ordered.facts.entries.iter().any(|entry| {
                        entry.kind == FACT_EVIDENCE
                            && entry.flags & FACT_FLAG_EVIDENCE_SATISFIED != 0
                    });
                    if !satisfied {
                        return Err(StepError::FinishWithoutEvidence);
                    }
                }
            }
        }
    }
    Ok(ValidatedAnswer {
        status: STATUS_DONE,
        state,
        actions,
    })
}

pub fn status_from_code(code: u16) -> Result<u16, StepError> {
    match code {
        STATUS_DONE | STATUS_NEEDS_REVIEW => Ok(code),
        STATUS_STATE_FORM_UNKNOWN => Err(StepError::StateFormUnknown),
        other => Err(StepError::BadStatus(other)),
    }
}

/// Hash of the exact host inputs; only this digest (not private text) is bound
/// into the durable step recording.
pub fn input_digest(
    state: &[u8],
    message: &[u8],
    facts: &[u8],
) -> Result<String, StepError> {
    if state.len() != STATE_BYTES
        || message.len() != MESSAGE_BYTES
        || facts.len() != FACTS_BYTES
    {
        return Err(StepError::Length("step input"));
    }
    let mut hasher = Sha256::new();
    hasher.update(b"opdbus-step-input-v1");
    hasher.update((state.len() as u64).to_le_bytes());
    hasher.update(state);
    hasher.update(message);
    hasher.update(facts);
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Convert validated numeric actions to the public typed DTOs.
pub fn typed_actions(actions: &[StepAction]) -> Vec<AgentAction> {
    actions
        .iter()
        .map(|action| AgentAction {
            kind: action.kind,
            target: (action.target != 0).then_some(action.target),
            secondary: (action.secondary != 0).then_some(action.secondary),
            tertiary: (action.tertiary != 0).then_some(action.tertiary),
            budget_share: action.budget_share,
            code: action.code,
            flags: action.flags,
        })
        .collect()
}

/// Closed, safe source metadata for a step version. Raw source bytes live in
/// the private core record; this summary is safe to include in plans.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepVersionSummary {
    pub digest: String,
    pub source_bytes: usize,
    pub form_version: u16,
    pub passed_gate: bool,
    pub gate_steps_run: Vec<u8>,
    pub first_failure: Option<u8>,
}

/// A deterministic replay record. Private inputs stay in the core; only the
/// digest and the returned status/action count are safe metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepReplayRecord {
    pub agent_id: String,
    pub step_digest: String,
    pub input_digest: String,
    pub status: u16,
    pub action_count: usize,
    pub output_state_digest: String,
    pub message_sequence: u64,
}

pub fn step_source_digest(source_hex: &str) -> Result<(Vec<u8>, String), StepError> {
    let cleaned: String = source_hex
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned.len() % 2 != 0 || cleaned.len() > MAX_STEP_SOURCE_BYTES * 2 {
        return Err(StepError::Length("step source"));
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    let raw = cleaned.as_bytes();
    for pair in raw.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or(StepError::Length("step source"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or(StepError::Length("step source"))?;
        bytes.push(((hi << 4) | lo) as u8);
    }
    if bytes.is_empty() {
        return Err(StepError::Length("step source"));
    }
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((bytes, digest))
}

pub fn value_bytes_len(value: &Value) -> usize {
    serde_json::to_vec(value).map(|bytes| bytes.len()).unwrap_or(usize::MAX)
}
