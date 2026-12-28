//! Control-plane chatbot reasoning episode plugin
//!
//! Declares the canonical schema for the chatbot's reasoning episodes —
//! every field, PII classification, significance, and vectorization contract.
//! THE PLUGIN IS THE SCHEMA: downstream (CozoDB, Accountability UI,
//! gRPC EventChainService) inherits from this definition.
//!
//! Related: REQ-1 through REQ-10 (Control-Plane Chatbot Reasoning Episode
//! Vectorization spec). This plugin covers REQ-2 (episode record fields)
//! and REQ-3 (plugin schema registration).

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatInput {
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub conversation_id: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatOutput {
    pub content: String,
    pub provider: String,
    pub model: String,
    pub finish_reason: String,
    pub usage: serde_json::Value,
}
use anyhow::Result;
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::prelude::*;
use std::collections::BTreeMap;

const DEFAULT_COLLECTION: &str = "ctl_plane_reasoning_episodes";
const DEFAULT_DEDUP_WINDOW_HRS: u32 = 24;
const DEFAULT_QUEUE_ALERT_THRESHOLD: u32 = 50;
const DEFAULT_EMBEDDING_PLUGIN: &str = "embedding_model";

// ── Config (vectorization pipeline tuning) ──────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CtlPlaneChatbotConfig {
    #[serde(default = "default_embedding_plugin")]
    #[schemars(extend("const" = DEFAULT_EMBEDDING_PLUGIN))]
    pub embedding_plugin: String,
    #[serde(default = "default_collection")]
    /// Reserved legacy collection label; no Qdrant episode index is implemented.
    #[schemars(extend("const" = DEFAULT_COLLECTION), extend("readOnly" = true))]
    pub qdrant_collection: String,
    #[serde(default)]
    pub vector_dims: MatryoshkaDim,
    #[serde(default)]
    #[schemars(extend("const" = "float"))]
    pub output_dtype: OutputDtype,
    #[serde(default)]
    #[schemars(extend("const" = "document"))]
    pub input_type: InputType,
    #[serde(default = "default_dedup_window_hrs")]
    /// Reserved legacy value; content-based episode merging is not implemented.
    #[schemars(extend("const" = DEFAULT_DEDUP_WINDOW_HRS), extend("readOnly" = true))]
    pub dedup_window_hrs: u32,
    #[serde(default = "default_queue_alert_threshold")]
    /// Reserved legacy value; vectorization is explicitly invoked, without a queue.
    #[schemars(extend("const" = DEFAULT_QUEUE_ALERT_THRESHOLD), extend("readOnly" = true))]
    pub queue_alert_threshold: u32,
    #[serde(default)]
    /// Reserved legacy value; each completed native Chat creates one episode.
    #[schemars(extend("const" = "flat"), extend("readOnly" = true))]
    pub nesting_policy: NestingPolicy,
    #[serde(default = "default_true")]
    pub vectorization_enabled: bool,
}

fn default_embedding_plugin() -> String {
    DEFAULT_EMBEDDING_PLUGIN.into()
}
fn default_collection() -> String {
    DEFAULT_COLLECTION.into()
}
fn default_chat_llm_plugin() -> String {
    "large_language_model".into()
}
fn default_true() -> bool {
    true
}

impl Default for CtlPlaneChatbotConfig {
    fn default() -> Self {
        Self {
            embedding_plugin: default_embedding_plugin(),
            qdrant_collection: default_collection(),
            vector_dims: MatryoshkaDim::D1024,
            output_dtype: OutputDtype::Float,
            input_type: InputType::Document,
            dedup_window_hrs: DEFAULT_DEDUP_WINDOW_HRS,
            queue_alert_threshold: DEFAULT_QUEUE_ALERT_THRESHOLD,
            nesting_policy: NestingPolicy::Flat,
            vectorization_enabled: true,
        }
    }
}

// ── Schema state (schemars-derived) ─────────────────────────────────────────

/// Accepted output dimension of the configured embedding owner. Episode
/// vectorization verifies this exact dimension; it does not truncate or migrate
/// existing vectors when the setting changes.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
pub enum MatryoshkaDim {
    #[serde(rename = "256")]
    D256,
    #[serde(rename = "512")]
    D512,
    #[serde(rename = "1024")]
    D1024,
    #[serde(rename = "2048")]
    D2048,
}

impl Default for MatryoshkaDim {
    fn default() -> Self {
        MatryoshkaDim::D1024
    }
}

impl MatryoshkaDim {
    /// Numeric dimensionality.
    pub fn dims(&self) -> u32 {
        match self {
            MatryoshkaDim::D256 => 256,
            MatryoshkaDim::D512 => 512,
            MatryoshkaDim::D1024 => 1024,
            MatryoshkaDim::D2048 => 2048,
        }
    }
}

/// Historical output formats. The current episode owner supports only `float`;
/// the config contract fixes this value until other formats have backing code.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum OutputDtype {
    Float,
    Int8,
    Uint8,
    Binary,
    Ubinary,
}

impl Default for OutputDtype {
    fn default() -> Self {
        OutputDtype::Float
    }
}

/// Retrieval `input_type` (Voyage input_type). Voyage prepends a retrieval prompt
/// based on this: documents embed as `document`, queries as `query`. The Voyage
/// FAQ says **not** to omit it / use `None` for retrieval, so `None` is
/// intentionally not offered here. Stored reasoning episodes are documents →
/// default `document`; the search side uses `query`. Embeddings with and without
/// input_type stay compatible, so this is a quality knob, not a space knob.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum InputType {
    Query,
    Document,
}

impl Default for InputType {
    fn default() -> Self {
        InputType::Document
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum NestingPolicy {
    Flat,
    Nested,
}

impl Default for NestingPolicy {
    fn default() -> Self {
        NestingPolicy::Flat
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Goal,
    ToolResult,
    Interrupt,
    Replan,
    SystemEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ExitReason {
    ToolCall,
    ResponseEmitted,
    DirectionChange,
    GoalAchieved,
    ConfigSet,
    TaskScheduled,
    Interrupt,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeClass {
    GoalAchieved,
    ConfigSet,
    TaskScheduled,
    Delegated,
    Interrupted,
    DirectionChanged,
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
pub enum SignificanceLevel {
    Contextual,
    Signal,
}

impl Default for SignificanceLevel {
    fn default() -> Self {
        SignificanceLevel::Contextual
    }
}

fn default_dedup_window_hrs() -> u32 {
    DEFAULT_DEDUP_WINDOW_HRS
}
fn default_queue_alert_threshold() -> u32 {
    DEFAULT_QUEUE_ALERT_THRESHOLD
}
fn default_running() -> bool {
    true
}
fn default_reasoning_active() -> bool {
    false
}
fn default_embedding_queue_depth() -> u32 {
    0
}
fn default_false() -> bool {
    false
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReasoningEpisode {
    #[schemars(description = "Verified principal that executed this episode [PII]", extend("readOnly" = true))]
    pub principal_id: String,
    #[schemars(description = "Verified identity session that executed this episode [PII]", extend("readOnly" = true))]
    pub session_id: String,
    #[schemars(description = "Immutable verified session genesis binding [PII]", extend("readOnly" = true))]
    pub session_genesis: String,
    #[schemars(description = "Verified principal on whose behalf the episode ran [PII]", extend("readOnly" = true))]
    pub on_behalf_of: String,
    #[schemars(
        description = "Unique ID (UUID v7 for time-ordering)",
        example = &"01912abc-def0-7abc-8def-0123456789ab",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.episode-id@v1")
    )]
    pub episode_id: String,
    #[schemars(
        description = "ISO-8601 timestamp of reasoning entry",
        example = &"2025-05-29T14:30:00Z",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.started-at@v1")
    )]
    pub started_at: String,
    #[schemars(
        description = "ISO-8601 timestamp of reasoning exit",
        example = &"2025-05-29T14:30:05Z",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.ended-at@v1")
    )]
    pub ended_at: String,
    #[schemars(
        description = "Wall-clock duration in milliseconds",
        example = 5000,
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.duration-ms@v1")
    )]
    pub duration_ms: u64,
    #[schemars(
        description = "What caused reasoning to start",
        example = &"goal",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.trigger@v1")
    )]
    pub trigger: Trigger,
    #[schemars(
        description = "What ended reasoning",
        example = &"tool_call",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.exit-reason@v1")
    )]
    pub exit_reason: ExitReason,
    #[schemars(
        description = "High-level goal or prompt active at episode start [PII]",
        example = &"Configure VLAN isolation for tenant-3",
        extend("readOnly" = true),
        extend("x-opdbus-private" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.goal-text@v1")
    )]
    pub goal_text: Option<String>,
    #[schemars(
        description = "Compact natural-language summary of reasoning — primary embedding input [PII]",
        example = &"Evaluated 3 bridge configs, chose br-tenant3 for isolation",
        extend("readOnly" = true),
        extend("x-opdbus-private" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.reasoning-summary@v1")
    )]
    pub reasoning_summary: Option<String>,
    #[serde(default)]
    #[schemars(
        description = "Ordered list of tools/plugins/MCP calls made during the episode",
        example = &["ovs_list_bridges", "ovs_create_bridge"],
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.tools-consulted@v1")
    )]
    pub tools_consulted: Vec<String>,
    #[schemars(
        description = "The decision, plan, or action the episode produced [PII]",
        example = &"Create br-tenant3 with VLAN 103 tagged ports",
        extend("readOnly" = true),
        extend("x-opdbus-private" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.decision-output@v1")
    )]
    pub decision_output: Option<String>,
    #[schemars(
        description = "Classification of episode outcome. goal_achieved/config_set/task_scheduled => Signal significance",
        example = &"config_set",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.outcome-class@v1")
    )]
    pub outcome_class: OutcomeClass,
    #[schemars(
        range(min = 0.0, max = 1.0),
        description = "Optional confidence 0.0-1.0 if the model emits one",
        example = 0.87,
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.confidence@v1")
    )]
    pub confidence: Option<f64>,
    #[schemars(
        description = "Plugin that owns the context being reasoned about",
        example = &"ovsdb_bridge",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.plugin-id@v1")
    )]
    pub plugin_id: Option<String>,
    #[schemars(
        description = "Groups episodes belonging to the same high-level task chain",
        example = &"vlan-isolation-task-3",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.conversation-id@v1")
    )]
    pub conversation_id: Option<String>,
    #[schemars(
        description = "SHA-256 of the typed serialized episode with content_hash set to the empty string; validates immutable episode content and embedding updates",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.content-hash@v1")
    )]
    pub content_hash: String,
    #[serde(default = "default_false")]
    #[schemars(
        description = "If true, goal_text, reasoning_summary and decision_output are omitted before embedding. Native Chat sets this conservatively; no PII classifier or release workflow is implemented",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.pii-flagged@v1")
    )]
    pub pii_flagged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Present when the episode is an event-triggered agent run (OD-63): status, timing, token usage and the action timeline",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.run@v1")
    )]
    pub run: Option<RunRecord>,
}

/// Terminal state of an event-triggered agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Succeeded,
    Dropped,
    Failed,
    Timeout,
}

/// One action the run performed (or was refused).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunAction {
    /// `plugin.method`.
    pub method: String,
    pub ok: bool,
    pub duration_ms: u64,
    /// Refusal or error, bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The run record an event-triggered agent commits with its episode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    pub status: RunStatus,
    pub trigger_id: String,
    /// blake3 digest of the triggering topic (the topic itself may be data).
    pub topic_ref: String,
    pub queued_ms: u64,
    pub duration_ms: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
    #[serde(default)]
    pub actions: Vec<RunAction>,
    /// Why the run ended other than `succeeded`, bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Significance {
    #[schemars(
        description = "Reasoning episodes are always at least Contextual. goal_achieved/config_set/task_scheduled => Signal",
        example = &"Signal",
        extend("readOnly" = true),
        extend("default" = &"Contextual"),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.significance-level@v1")
    )]
    pub level: SignificanceLevel,
    #[schemars(
        description = "Significance rule that was evaluated",
        example = &"outcome_class in [goal_achieved, config_set, task_scheduled]",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.significance-rule@v1")
    )]
    pub rule: Option<String>,
}

/// One knowledge push the context engine produced for this exact identity
/// scope. Durable in the private episode Cozo owner, projected into the
/// private SHM document, and announced to the UI by a content-free wake.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KnowledgePush {
    #[schemars(description = "Verified principal this push belongs to [PII]", extend("readOnly" = true))]
    pub principal_id: String,
    #[schemars(description = "Verified identity session this push belongs to [PII]", extend("readOnly" = true))]
    pub session_id: String,
    #[schemars(description = "Immutable verified session genesis binding [PII]", extend("readOnly" = true))]
    pub session_genesis: String,
    #[schemars(
        description = "Durable push id: the zero-padded scope revision that committed it, so ids order by commit",
        example = &"00000000000000000042",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.push-id@v1")
    )]
    pub push_id: String,
    #[schemars(
        description = "Context-engine push id (idempotency key across retries)",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.source-id@v1")
    )]
    pub source_id: String,
    #[schemars(
        description = "ISO-8601 time the context engine produced the push",
        example = &"2026-09-19T14:30:00Z",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.created-at@v1")
    )]
    pub created_at: String,
    #[schemars(
        description = "What triggered the push (context engine trigger name)",
        example = &"ErrorAssistance",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.trigger@v1")
    )]
    pub trigger: String,
    #[schemars(
        description = "Why the engine pushed it [PII]",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.trigger-reason@v1")
    )]
    pub trigger_reason: String,
    #[schemars(
        range(min = 0.0, max = 1.0),
        description = "Engine relevance score 0.0-1.0",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.relevance@v1")
    )]
    pub relevance_score: f64,
    #[schemars(
        with = "serde_json::Value",
        description = "Typed knowledge content as the engine emitted it [PII]",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.content@v1")
    )]
    pub content: serde_json::Value,
    #[schemars(
        description = "Suggested next action, when the engine proposed one [PII]",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.suggested-action@v1")
    )]
    pub suggested_action: Option<String>,
    #[schemars(
        description = "SHA-256 of the typed push serialized with content_hash set to the empty string",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.content-hash@v1")
    )]
    pub content_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.ctl-plane-chatbot.schema@v6"))]
#[schemars(extend("x-oscal-category" = "llm"))]
pub struct CtlPlaneChatbotState {
    #[serde(default)]
    #[schemars(with = "serde_json::Value", description = "Private identity-scoped durable episode snapshot; absent from public projections", extend("readOnly" = true))]
    pub episodes: BTreeMap<String, ReasoningEpisode>,
    #[serde(default)]
    #[schemars(description = "Total durable episodes in the exact private identity scope", extend("readOnly" = true))]
    pub episode_count: u64,
    #[serde(default)]
    #[schemars(description = "True when the private SHM snapshot omits older durable episodes", extend("readOnly" = true))]
    pub episodes_truncated: bool,
    #[serde(default)]
    #[schemars(description = "Durable monotonic revision of the private identity scope; advanced by every episode and knowledge commit", extend("readOnly" = true))]
    pub episode_revision: u64,
    #[serde(default)]
    #[schemars(with = "serde_json::Value", description = "Private identity-scoped durable knowledge pushes (newest bounded window); absent from public projections", extend("readOnly" = true))]
    pub knowledge: BTreeMap<String, KnowledgePush>,
    #[serde(default)]
    #[schemars(description = "Total durable knowledge pushes in the exact private identity scope", extend("readOnly" = true))]
    pub knowledge_count: u64,
    #[serde(default)]
    #[schemars(description = "True when the private SHM snapshot omits older durable knowledge pushes", extend("readOnly" = true))]
    pub knowledge_truncated: bool,
    #[serde(default = "default_chat_llm_plugin")]
    #[schemars(
        description = "Reserved legacy field without an active config owner. Native Chat routing is selected through the threetched contract.",
        example = &"large_language_model",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.llm-plugin@v1")
    )]
    pub llm_plugin: String,
    #[serde(default)]
    #[schemars(
        description = "Reserved legacy field; no chatbot-specific model override is implemented. Native Chat uses threetched selection.",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.chat-model@v1")
    )]
    pub chat_model: String,
    #[serde(default = "default_embedding_plugin")]
    #[schemars(
        description = "Embedding surface this chatbot delegates to for vectorizing reasoning episodes (default embedding_model). The model/provider/dimensions live in that plugin; the chatbot holds no embedding model of its own.",
        example = &"embedding_model",
        extend("const" = DEFAULT_EMBEDDING_PLUGIN),
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.embedding-plugin@v1")
    )]
    pub embedding_plugin: String,
    #[serde(default = "default_collection")]
    #[schemars(
        description = "Reserved legacy label. Episodes and vectors are stored in the private Cozo owner; no Qdrant episode index is implemented.",
        extend("readOnly" = true),
        extend("const" = DEFAULT_COLLECTION),
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.qdrant-collection@v1")
    )]
    pub qdrant_collection: String,
    #[serde(default)]
    #[schemars(
        description = "Required embedding output dimension. The result must match the embedding owner's configured dimension; existing vectors are not automatically truncated or migrated.",
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.vector-dims@v1")
    )]
    pub vector_dims: MatryoshkaDim,
    #[serde(default)]
    #[schemars(
        description = "Stored vector format. Only float is implemented by the private episode owner.",
        extend("const" = "float"),
        extend("x-opdbus-exact-json-schema" = true),
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.output-dtype@v1")
    )]
    pub output_dtype: OutputDtype,
    #[serde(default)]
    #[schemars(
        description = "Retrieval input_type (Voyage). Documents embed as 'document', queries as 'query' — Voyage prepends a retrieval prompt. None/omitted is discouraged for retrieval so it is not offered. Stored episodes default to document.",
        extend("const" = "document"),
        extend("x-opdbus-exact-json-schema" = true),
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.input-type@v1")
    )]
    pub input_type: InputType,
    #[serde(default = "default_dedup_window_hrs")]
    #[schemars(
        description = "Reserved legacy value. Content-based episode merging is not implemented; each completed native Chat has its own immutable episode.",
        extend("readOnly" = true),
        extend("const" = DEFAULT_DEDUP_WINDOW_HRS),
        extend("x-opdbus-exact-json-schema" = true),
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.dedup-window-hrs@v1")
    )]
    pub dedup_window_hrs: u32,
    #[serde(default = "default_queue_alert_threshold")]
    #[schemars(
        description = "Reserved legacy value. Vectorization is explicitly invoked; no background embedding queue or alerting is implemented.",
        extend("readOnly" = true),
        extend("const" = DEFAULT_QUEUE_ALERT_THRESHOLD),
        extend("x-opdbus-exact-json-schema" = true),
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.queue-alert-threshold@v1")
    )]
    pub queue_alert_threshold: u32,
    #[serde(default)]
    #[schemars(
        description = "Reserved legacy value. Trigger nesting is not implemented; each completed native Chat creates one episode.",
        extend("readOnly" = true),
        extend("const" = "flat"),
        extend("x-opdbus-exact-json-schema" = true),
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.nesting-policy@v1")
    )]
    pub nesting_policy: NestingPolicy,
    #[serde(default = "default_true")]
    #[schemars(
        description = "Enable explicit episode vectorization through the canonical embedding_model owner",
        extend("x-oscal-subid" = "mut.software.plugin.ctl-plane-chatbot.vectorization-enabled@v1")
    )]
    pub vectorization_enabled: bool,
    #[serde(default = "default_running")]
    #[schemars(
        description = "Whether the chatbot is currently active",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.running@v1")
    )]
    pub running: bool,
    #[serde(default = "default_reasoning_active")]
    #[schemars(
        description = "Whether the chatbot is currently in reasoning state (REQ-1)",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.reasoning-active@v1")
    )]
    pub reasoning_active: bool,
    #[serde(default = "default_embedding_queue_depth")]
    #[schemars(
        description = "Reserved observation; no embedding queue producer is implemented, so this field is absent from committed episode state",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.embedding-queue-depth@v1")
    )]
    pub embedding_queue_depth: u32,
    #[schemars(
        description = "Reserved observation; no aggregate last-vectorized timestamp producer is implemented",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.last-vectorized-at@v1")
    )]
    pub last_vectorized_at: Option<String>,
    #[schemars(
        description = "Reserved legacy observation. Episode vectors are scoped by principal, session and genesis in the private Cozo store; they are not written into SealedId",
        example = &"a1b2c3d4-e5f6-7890-abcd-ef0123456789",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.vector-id@v1")
    )]
    pub vector_id: Option<String>,
    #[schemars(
        description = "REQ-3: Always at least Contextual. goal_achieved/config_set/task_scheduled => Signal",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.significance@v1")
    )]
    pub significance: Option<Significance>,
}

// ── Plugin struct ────────────────────────────────────────────────────────────

pub struct CtlPlaneChatbotPlugin;

impl CtlPlaneChatbotPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CtlPlaneChatbotPlugin {
    fn default() -> Self {
        Self::new()
    }
}

// ── StatePlugin impl ─────────────────────────────────────────────────────────

#[async_trait]
impl StatePlugin for CtlPlaneChatbotPlugin {
    fn name(&self) -> &str {
        "ctl_plane_chatbot"
    }
    fn version(&self) -> &str {
        "4.2.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = ctl_plane_chatbot_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "chatbot.read")))
    }

    fn is_available(&self) -> bool {
        // Always available — the chatbot is the control plane itself
        true
    }

    fn unavailable_reason(&self) -> String {
        String::new()
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let cur: CtlPlaneChatbotConfig = simd_json::serde::from_owned_value(current.clone())?;
        let des: CtlPlaneChatbotConfig = simd_json::serde::from_owned_value(desired.clone())?;

        let mut actions = Vec::new();
        macro_rules! field_diff {
            ($field:ident, $key:expr_2021) => {
                if cur.$field != des.$field {
                    actions.push(StateAction::Modify {
                        resource: $key.into(),
                        changes: simd_json::serde::to_owned_value(&des.$field)?,
                    });
                }
            };
        }
        field_diff!(embedding_plugin, "embedding_plugin");
        field_diff!(qdrant_collection, "qdrant_collection");
        field_diff!(vector_dims, "vector_dims");
        field_diff!(output_dtype, "output_dtype");
        field_diff!(input_type, "input_type");
        field_diff!(dedup_window_hrs, "dedup_window_hrs");
        field_diff!(queue_alert_threshold, "queue_alert_threshold");
        field_diff!(nesting_policy, "nesting_policy");
        field_diff!(vectorization_enabled, "vectorization_enabled");

        Ok(StateDiff {
            plugin: self.name().into(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: format!("{:x}", md5::compute(simd_json::to_string(current)?)),
                desired_hash: format!("{:x}", md5::compute(simd_json::to_string(desired)?)),
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let _ = diff;
        anyhow::bail!(
            "generic ctl_plane_chatbot state apply is unsupported; use the canonical set_config method with durable revision CAS"
        )
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let _ = desired;
        anyhow::bail!(
            "generic ctl_plane_chatbot verification is unsupported; use the canonical durable get_config receipt"
        )
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!(
            "generic ctl_plane_chatbot checkpoints are unsupported; no canonical durable checkpoint owner is declared"
        )
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        let _ = checkpoint;
        anyhow::bail!(
            "generic ctl_plane_chatbot rollback is unsupported; use an explicit set_config revision transition"
        )
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

pub(crate) fn ctl_plane_chatbot_schema() -> PluginSchema {
    use super::ctl_plane_chatbot_methods::{
        ClassifySignificanceInput, ClassifySignificanceOutput, GetConfigInput, GetConfigOutput,
        GetDoorbellInput, GetDoorbellOutput, GetEpisodeInput, GetEpisodeOutput, ListEpisodesInput,
        ListEpisodesOutput, ListKnowledgeInput, ListKnowledgeOutput, QueryContextInput,
        QueryContextOutput, SetConfigInput, SetConfigOutput, VectorizeInput, VectorizeOutput,
    };
    let root = serde_json::to_value(schemars::schema_for!(CtlPlaneChatbotState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "ctl_plane_chatbot",
        "4.2.0",
        "Control-plane chatbot reasoning episode contract, PII-aware significance rules, durable singleton configuration, and typed embedding facade",
        &root,
    );
    // Finite FieldType maps cannot retain every constraint of the typed
    // episode. Replace the adapter placeholder with its complete schema,
    // derived from the same Rust type before the plugin is ever published.
    schema
        .fields
        .get_mut("episodes")
        .expect("episode snapshot field")
        .field_type = op_state_store::FieldType::exact_json_schema(
        serde_json::to_value(schemars::schema_for!(BTreeMap<String, ReasoningEpisode>))
            .expect("episode map schema serializes"),
    )
    .expect("episode snapshot schema is self-contained");
    schema
        .fields
        .get_mut("knowledge")
        .expect("knowledge snapshot field")
        .field_type = op_state_store::FieldType::exact_json_schema(
        serde_json::to_value(schemars::schema_for!(BTreeMap<String, KnowledgePush>))
            .expect("knowledge map schema serializes"),
    )
    .expect("knowledge snapshot schema is self-contained");

    // Durable writes are announced as signals so the chain (and the vector
    // projection, OD-64) records the committed document under its own
    // schema — the schema is the noise filter for what gets embedded.
    schema.signals.push(op_state_store::SignalDecl {
        name: "episode_committed".to_string(),
        payload: Some(
            simd_json::serde::to_owned_value(schemars::schema_for!(ReasoningEpisode))
                .expect("episode schema serializes"),
        ),
        subid: "evt.service.ctl-plane-chatbot.episode.committed@v1".to_string(),
    });
    schema.signals.push(op_state_store::SignalDecl {
        name: "knowledge_committed".to_string(),
        payload: Some(
            simd_json::serde::to_owned_value(schemars::schema_for!(KnowledgePush))
                .expect("knowledge schema serializes"),
        ),
        subid: "evt.service.ctl-plane-chatbot.knowledge.committed@v1".to_string(),
    });

    // Add methods
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    schema.methods.insert(
        "get_config".to_string(),
        method_decl_from_schemars_with_output::<GetConfigInput, GetConfigOutput>(
            "get_config",
            SideEffect::Read,
            true,
            "chatbot.read",
            "obs.service.ctl-plane-chatbot.config.get@v1",
        ),
    );
    schema.methods.insert(
        "set_config".to_string(),
        method_decl_from_schemars_with_output::<SetConfigInput, SetConfigOutput>(
            "set_config",
            SideEffect::Mutation,
            false,
            "chatbot.invoke",
            "mut.service.ctl-plane-chatbot.config.set@v1",
        ),
    );
    schema.methods.insert(
        "list_episodes".to_string(),
        method_decl_from_schemars_with_output::<ListEpisodesInput, ListEpisodesOutput>(
            "list_episodes",
            SideEffect::Read,
            true,
            "chatbot.read",
            "obs.service.ctl-plane-chatbot.episode.list@v1",
        ),
    );
    schema.methods.insert(
        "get_episode".to_string(),
        method_decl_from_schemars_with_output::<GetEpisodeInput, GetEpisodeOutput>(
            "get_episode",
            SideEffect::Read,
            true,
            "chatbot.read",
            "obs.service.ctl-plane-chatbot.episode.get@v1",
        ),
    );
    schema.methods.insert(
        "list_knowledge".to_string(),
        method_decl_from_schemars_with_output::<ListKnowledgeInput, ListKnowledgeOutput>(
            "list_knowledge",
            SideEffect::Read,
            true,
            "chatbot.read",
            "obs.service.ctl-plane-chatbot.knowledge.list@v1",
        ),
    );
    schema.methods.insert(
        "get_doorbell".to_string(),
        method_decl_from_schemars_with_output::<GetDoorbellInput, GetDoorbellOutput>(
            "get_doorbell",
            SideEffect::Read,
            true,
            "chatbot.read",
            "obs.service.ctl-plane-chatbot.doorbell.get@v1",
        ),
    );
    schema.methods.insert(
        "query_context".to_string(),
        method_decl_from_schemars_with_output::<QueryContextInput, QueryContextOutput>(
            "query_context",
            SideEffect::Read,
            true,
            "chatbot.read",
            "obs.service.ctl-plane-chatbot.context.query@v1",
        ),
    );
    schema.methods.insert(
        "classify_significance".to_string(),
        method_decl_from_schemars_with_output::<
            ClassifySignificanceInput,
            ClassifySignificanceOutput,
        >(
            "classify_significance",
            SideEffect::Read,
            true,
            "chatbot.invoke",
            "mut.service.ctl-plane-chatbot.classify@v1",
        ),
    );
    schema.methods.insert(
        "vectorize".to_string(),
        method_decl_from_schemars_with_output::<VectorizeInput, VectorizeOutput>(
            "vectorize",
            SideEffect::Mutation,
            false,
            "chatbot.invoke",
            "mut.service.ctl-plane-chatbot.vectorize@v1",
        ),
    );
    schema.methods.insert(
        "Chat".to_string(),
        method_decl_from_schemars_with_output::<ChatInput, ChatOutput>(
            "Chat",
            SideEffect::Mutation,
            false,
            "chatbot.invoke",
            "mut.service.ctl-plane-chatbot.chat@v1",
        ),
    );

    schema.dependencies.push("embedding_model".to_string());

    schema.capabilities.insert(
        "chatbot.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "chatbot.read".to_string(),
            description: "Grants: get_config, list_episodes, get_episode, query_context."
                .to_string(),
        },
    );
    schema.capabilities.insert(
        "chatbot.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "chatbot.invoke".to_string(),
            description: "Grants: set_config, classify_significance, vectorize, Chat.".to_string(),
        },
    );

    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_methods_are_typed_and_pure_classification_is_idempotent() {
        let schema = ctl_plane_chatbot_schema();
        assert_eq!(schema.version, "4.2.0");
        for method in [
            "get_config",
            "set_config",
            "list_episodes",
            "get_episode",
            "get_doorbell",
            "list_knowledge",
            "query_context",
            "classify_significance",
            "vectorize",
            "Chat",
        ] {
            let declaration = &schema.methods[method];
            assert!(declaration.returns.is_some());
            assert_ne!(declaration.args, simd_json::json!(null));
        }
        let classify = &schema.methods["classify_significance"];
        assert_eq!(classify.side_effect, op_state_store::SideEffect::Read);
        assert!(classify.idempotent);
        let vectorize = &schema.methods["vectorize"];
        let args = simd_json::to_string(&vectorize.args).unwrap();
        let returns = simd_json::to_string(vectorize.returns.as_ref().unwrap()).unwrap();
        assert!(args.contains("episode"));
        assert!(returns.contains("vector"));
        assert!(returns.contains("config_revision"));
        assert!(!returns.contains("vector_id"));
    }

    #[test]
    fn complete_config_fields_are_a_valid_partial_root_without_fake_runtime_state() {
        let schema = ctl_plane_chatbot_schema();
        let state = super::super::ctl_plane_chatbot_methods::config_state_fields(
            &CtlPlaneChatbotConfig::default(),
        )
        .unwrap();
        let state = simd_json::serde::to_owned_value(state).unwrap();
        assert!(schema.validate(&state).valid);
        assert!(state.get("running").is_none());
        assert!(state.get("reasoning_episode").is_none());
        assert!(state.get("vector_id").is_none());
    }

    #[tokio::test]
    async fn generic_lifecycle_hooks_never_claim_durable_config_effects() {
        let plugin = CtlPlaneChatbotPlugin::new();
        let current = simd_json::serde::to_owned_value(CtlPlaneChatbotConfig::default()).unwrap();
        let desired_config = CtlPlaneChatbotConfig {
            vectorization_enabled: false,
            ..CtlPlaneChatbotConfig::default()
        };
        let desired = simd_json::serde::to_owned_value(desired_config).unwrap();
        let diff = plugin.calculate_diff(&current, &desired).await.unwrap();
        assert_eq!(diff.actions.len(), 1, "pure diff remains descriptive only");
        assert!(plugin.apply_state(&diff).await.is_err());
        assert!(plugin.verify_state(&desired).await.is_err());
        assert!(plugin.create_checkpoint().await.is_err());
        let checkpoint = Checkpoint {
            id: "untrusted-fixture".into(),
            plugin: plugin.name().into(),
            timestamp: 0,
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        };
        assert!(plugin.rollback(&checkpoint).await.is_err());
        let capabilities = StatePlugin::capabilities(&plugin);
        assert!(!capabilities.supports_rollback);
        assert!(!capabilities.supports_checkpoints);
        assert!(!capabilities.supports_verification);
        assert!(!capabilities.atomic_operations);
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(CtlPlaneChatbotState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        for subid in subids {
            assert!(
                crate::state_plugins::common::oscal::validate_subid(&subid).is_ok(),
                "invalid subid: {subid}"
            );
        }
    }

    fn collect_subids(value: &serde_json::Value, out: &mut Vec<String>) {
        if let Some(obj) = value.as_object() {
            if let Some(subid) = obj.get("x-oscal-subid").and_then(|v| v.as_str()) {
                out.push(subid.to_string());
            }
            for v in obj.values() {
                collect_subids(v, out);
            }
        }
        if let Some(arr) = value.as_array() {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("ctl_plane_chatbot", |_ctx| std::sync::Arc::new(CtlPlaneChatbotPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "ctl_plane_chatbot",
        contract_sha256: "384b7ae3b00c0937eea12aad1f80bf6354a7d6ba615ba49d6ec30262ba41f7eb",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["text_markup_structured_content","enumerations_sets_choice","identifiers_references","ai_search_analytics","temporal_date_time","observability_audit_governance","coding_vcs_software_architecture","quantities","ui_presentation_expressions","devops_cloud_sre","networking_infrastructure_systems","security_secrets_cryptography","workflow_distributed_systems_orchestration"],"types":["enum","session_ref","model_ref","score","digest","duration","timestamp","uuid","prompt","actor_ref","plugin_ref","explanation","method_ref","count","record_ref","limit","query","name","feature_flag","version","display_text","uri","tag_list","idempotency_key","embedding","capability_ref","schema_ref"],"restricted_reasons":["personal","secret","recorded_content"],"labels":[
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",220,"contents"],"restricted":"unresolved","targets":["method_input:Chat#/methods/Chat/args"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",180,"contents"],"restricted":"unresolved","targets":["method_input:Chat#/methods/Chat/args/$defs/ChatMessage"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_input:Chat#/methods/Chat/args/$defs/ChatMessage/additionalProperties"]},
{"run":0,"category":0,"secret":["no",40,"model"],"personal":["no",140,"model"],"restricted":"unresolved","targets":["method_input:Chat#/methods/Chat/args/$defs/ChatMessage/properties/content"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:Chat#/methods/Chat/args/$defs/ChatMessage/properties/role"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_input:Chat#/methods/Chat/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,970],"secret":["no",70,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:Chat#/methods/Chat/args/properties/conversation_id"]},
{"run":0,"category":0,"secret":["no",50,"model"],"personal":["no",140,"model"],"restricted":"unresolved","targets":["method_input:Chat#/methods/Chat/args/properties/message"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",200,"contents"],"restricted":"unresolved","targets":["method_input:Chat#/methods/Chat/args/properties/messages"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",200,"contents"],"restricted":"unresolved","targets":["method_input:Chat#/methods/Chat/args/properties/messages/items"]},
{"run":0,"category":3,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:Chat#/methods/Chat/args/properties/model"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:Chat#/methods/Chat/args/properties/provider"]},
{"run":0,"secret":["yes",50,"contents"],"personal":["yes",140,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_input:classify_significance#/methods/classify_significance/args"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ExitReason","method_result:get_episode#/methods/get_episode/returns/$defs/ExitReason","method_result:list_episodes#/methods/list_episodes/returns/$defs/ExitReason","method_result:query_context#/methods/query_context/returns/$defs/ExitReason","signal:episode_committed#/signals/0/payload/$defs/ExitReason","state#/fields/episodes/field_type/json_schema/$defs/ExitReason"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/OutcomeClass","method_result:get_episode#/methods/get_episode/returns/$defs/OutcomeClass","method_result:list_episodes#/methods/list_episodes/returns/$defs/OutcomeClass","method_result:query_context#/methods/query_context/returns/$defs/OutcomeClass","signal:episode_committed#/signals/0/payload/$defs/OutcomeClass","state#/fields/episodes/field_type/json_schema/$defs/OutcomeClass"]},
{"run":0,"secret":["yes",10,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/additionalProperties","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/additionalProperties","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/additionalProperties","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/additionalProperties","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/confidence","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/confidence","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/confidence","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/confidence","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/confidence"]},
{"run":0,"category":2,"type":[4,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/content_hash","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/content_hash","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/content_hash","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/content_hash","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/content_hash"]},
{"run":0,"category":2,"type":[1,710],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/conversation_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/conversation_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/conversation_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/conversation_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/conversation_id"]},
{"run":0,"category":0,"secret":["no",50,"panel"],"personal":["yes",420,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/decision_output","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/decision_output","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/decision_output","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/decision_output","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/decision_output"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/duration_ms","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/duration_ms","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/duration_ms","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/duration_ms","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/duration_ms"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/ended_at","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/ended_at","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/ended_at","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/ended_at","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/ended_at"]},
{"run":0,"category":2,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/episode_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/episode_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/episode_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/episode_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/episode_id"]},
{"run":0,"category":1,"type":[0,790],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/exit_reason","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/exit_reason","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/exit_reason","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/exit_reason","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/exit_reason"]},
{"run":0,"category":3,"type":[8,940],"secret":["no",30,"panel"],"personal":["yes",510,"panel"],"restricted":"yes","reasons":[0,2],"targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/goal_text","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/goal_text","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/goal_text","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/goal_text","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/goal_text"]},
{"run":0,"category":5,"type":[9,770],"secret":["no",20,"panel"],"personal":["yes",990,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/on_behalf_of","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/on_behalf_of","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/on_behalf_of","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/on_behalf_of","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/on_behalf_of"]},
{"run":0,"category":1,"type":[0,880],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/outcome_class","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/outcome_class","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/outcome_class","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/outcome_class","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/outcome_class"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/pii_flagged","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/pii_flagged","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/pii_flagged","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/pii_flagged","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/pii_flagged"]},
{"run":0,"category":2,"type":[10,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/plugin_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/plugin_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/plugin_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/plugin_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/plugin_id"]},
{"run":0,"category":5,"type":[9,890],"secret":["no",20,"panel"],"personal":["yes",970,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/principal_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/principal_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/principal_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/principal_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/principal_id"]},
{"run":0,"category":0,"type":[11,1000],"secret":["no",30,"panel"],"personal":["yes",520,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/reasoning_summary","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/reasoning_summary","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/reasoning_summary","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/reasoning_summary","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/reasoning_summary"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/run","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/run","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/run","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/run","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/run"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/run/anyOf/0","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/run/anyOf/0","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/run/anyOf/0","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/run/anyOf/0","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/run/anyOf/0"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/run/anyOf/1","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/run/anyOf/1","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/run/anyOf/1","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/run/anyOf/1","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/run/anyOf/1"]},
{"run":0,"category":2,"secret":["yes",60,"owner"],"personal":["yes",840,"panel"],"restricted":"yes","reasons":[0,1],"targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/session_genesis","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/session_genesis","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/session_genesis","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/session_genesis","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/session_genesis"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",100,"panel"],"personal":["yes",850,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/session_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/session_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/session_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/session_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/session_id"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/started_at","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/started_at","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/started_at","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/started_at","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/started_at"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/tools_consulted","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/tools_consulted","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/tools_consulted","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/tools_consulted","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/tools_consulted"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/tools_consulted/items","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/tools_consulted/items","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/tools_consulted/items","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/tools_consulted/items","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/tools_consulted/items"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/trigger","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/trigger","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/trigger","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/trigger","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/trigger"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction","method_result:query_context#/methods/query_context/returns/$defs/RunAction","signal:episode_committed#/signals/0/payload/$defs/RunAction","state#/fields/episodes/field_type/json_schema/$defs/RunAction"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/additionalProperties","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/additionalProperties","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/additionalProperties","method_result:query_context#/methods/query_context/returns/$defs/RunAction/additionalProperties","signal:episode_committed#/signals/0/payload/$defs/RunAction/additionalProperties","state#/fields/episodes/field_type/json_schema/$defs/RunAction/additionalProperties"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/properties/duration_ms","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/properties/duration_ms","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/properties/duration_ms","method_result:query_context#/methods/query_context/returns/$defs/RunAction/properties/duration_ms","signal:episode_committed#/signals/0/payload/$defs/RunAction/properties/duration_ms","state#/fields/episodes/field_type/json_schema/$defs/RunAction/properties/duration_ms"]},
{"run":0,"category":0,"type":[11,900],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/properties/error","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/properties/error","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/properties/error","method_result:query_context#/methods/query_context/returns/$defs/RunAction/properties/error","signal:episode_committed#/signals/0/payload/$defs/RunAction/properties/error","state#/fields/episodes/field_type/json_schema/$defs/RunAction/properties/error"]},
{"run":0,"category":6,"type":[12,940],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/properties/method","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/properties/method","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/properties/method","method_result:query_context#/methods/query_context/returns/$defs/RunAction/properties/method","signal:episode_committed#/signals/0/payload/$defs/RunAction/properties/method","state#/fields/episodes/field_type/json_schema/$defs/RunAction/properties/method"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/properties/ok","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/properties/ok","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/properties/ok","method_result:query_context#/methods/query_context/returns/$defs/RunAction/properties/ok","signal:episode_committed#/signals/0/payload/$defs/RunAction/properties/ok","state#/fields/episodes/field_type/json_schema/$defs/RunAction/properties/ok"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord","method_result:query_context#/methods/query_context/returns/$defs/RunRecord","signal:episode_committed#/signals/0/payload/$defs/RunRecord","state#/fields/episodes/field_type/json_schema/$defs/RunRecord"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/additionalProperties","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/additionalProperties","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/additionalProperties","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/additionalProperties","signal:episode_committed#/signals/0/payload/$defs/RunRecord/additionalProperties","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/actions","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/actions","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/actions","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/actions","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/actions","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/actions"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/actions/items","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/actions/items","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/actions/items","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/actions/items","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/actions/items","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/actions/items"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/duration_ms","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/duration_ms","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/duration_ms","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/duration_ms","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/duration_ms","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/duration_ms"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/queued_ms","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/queued_ms","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/queued_ms","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/queued_ms","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/queued_ms","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/queued_ms"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/reason","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/reason","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/reason","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/reason","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/reason","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/reason"]},
{"run":0,"category":1,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/status","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/status","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/status","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/status","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/status","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/status"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/tokens_in","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/tokens_in","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/tokens_in","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/tokens_in","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/tokens_in","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/tokens_in"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/tokens_out","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/tokens_out","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/tokens_out","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/tokens_out","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/tokens_out","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/tokens_out"]},
{"run":0,"category":2,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/topic_ref","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/topic_ref","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/topic_ref","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/topic_ref","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/topic_ref","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/topic_ref"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/trigger_id","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/trigger_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/trigger_id","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/trigger_id","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/trigger_id","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/trigger_id"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunStatus","method_result:get_episode#/methods/get_episode/returns/$defs/RunStatus","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunStatus","method_result:query_context#/methods/query_context/returns/$defs/RunStatus","signal:episode_committed#/signals/0/payload/$defs/RunStatus","state#/fields/episodes/field_type/json_schema/$defs/RunStatus"]},
{"run":0,"category":1,"type":[0,740],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/Trigger","method_result:get_episode#/methods/get_episode/returns/$defs/Trigger","method_result:list_episodes#/methods/list_episodes/returns/$defs/Trigger","method_result:query_context#/methods/query_context/returns/$defs/Trigger","signal:episode_committed#/signals/0/payload/$defs/Trigger","state#/fields/episodes/field_type/json_schema/$defs/Trigger"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/additionalProperties"]},
{"run":0,"secret":["yes",40,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_input:classify_significance#/methods/classify_significance/args/properties/episode"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_input:get_config#/methods/get_config/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:get_config#/methods/get_config/args/additionalProperties"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",170,"contents"],"restricted":"no","targets":["method_input:get_doorbell#/methods/get_doorbell/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_input:get_doorbell#/methods/get_doorbell/args/additionalProperties"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:get_episode#/methods/get_episode/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:get_episode#/methods/get_episode/args/additionalProperties"]},
{"run":0,"category":2,"type":[14,740],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_episode#/methods/get_episode/args/properties/episode_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:list_episodes#/methods/list_episodes/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:list_episodes#/methods/list_episodes/args/additionalProperties"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_episodes#/methods/list_episodes/args/properties/after_episode_id"]},
{"run":0,"category":7,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_episodes#/methods/list_episodes/args/properties/limit"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:list_knowledge#/methods/list_knowledge/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:list_knowledge#/methods/list_knowledge/args/additionalProperties"]},
{"run":0,"category":7,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_knowledge#/methods/list_knowledge/args/properties/limit"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",280,"contents"],"restricted":"yes","reasons":[2],"targets":["method_input:query_context#/methods/query_context/args"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",140,"schema"],"restricted":"no","targets":["method_input:query_context#/methods/query_context/args/additionalProperties"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query_context#/methods/query_context/args/properties/after_episode_id"]},
{"run":0,"category":7,"type":[15,820],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_context#/methods/query_context/args/properties/limit"]},
{"run":0,"category":8,"type":[16,830],"secret":["no",20,"model"],"personal":["no",130,"model"],"restricted":"yes","reasons":[2],"targets":["method_input:query_context#/methods/query_context/args/properties/query"]},
{"run":0,"category":7,"type":[15,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_context#/methods/query_context/args/properties/scan_limit"]},
{"run":0,"secret":["unresolved",250,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_input:set_config#/methods/set_config/args"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig"]},
{"run":0,"secret":["no",150,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/additionalProperties","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/additionalProperties","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/additionalProperties"]},
{"run":0,"category":4,"type":[5,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/dedup_window_hrs","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/dedup_window_hrs","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/dedup_window_hrs"]},
{"run":0,"category":2,"type":[10,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/embedding_plugin","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/embedding_plugin","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/embedding_plugin"]},
{"run":0,"category":1,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/input_type","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/input_type","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/input_type"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/nesting_policy","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/nesting_policy","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/nesting_policy"]},
{"run":0,"category":1,"type":[0,970],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/output_dtype","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/output_dtype","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/output_dtype"]},
{"run":0,"category":2,"type":[17,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/qdrant_collection","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/qdrant_collection","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/qdrant_collection"]},
{"run":0,"category":7,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/queue_alert_threshold","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/queue_alert_threshold","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/queue_alert_threshold"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/vector_dims","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/vector_dims","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/vector_dims"]},
{"run":0,"category":9,"type":[18,880],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/vectorization_enabled","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/vectorization_enabled","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/vectorization_enabled"]},
{"run":0,"category":1,"type":[0,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/InputType","method_result:get_config#/methods/get_config/returns/$defs/InputType","method_result:set_config#/methods/set_config/returns/$defs/InputType","state#/fields/input_type/field_type/json_schema/$defs/InputType"]},
{"run":0,"category":7,"type":[13,790],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/MatryoshkaDim","method_result:get_config#/methods/get_config/returns/$defs/MatryoshkaDim","method_result:set_config#/methods/set_config/returns/$defs/MatryoshkaDim"]},
{"run":0,"category":1,"type":[0,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/NestingPolicy","method_result:get_config#/methods/get_config/returns/$defs/NestingPolicy","method_result:set_config#/methods/set_config/returns/$defs/NestingPolicy","state#/fields/nesting_policy/field_type/json_schema/$defs/NestingPolicy"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/OutputDtype","method_result:get_config#/methods/get_config/returns/$defs/OutputDtype","method_result:set_config#/methods/set_config/returns/$defs/OutputDtype","state#/fields/output_dtype/field_type/json_schema/$defs/OutputDtype"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/additionalProperties"]},
{"run":0,"secret":["unresolved",260,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_input:set_config#/methods/set_config/args/properties/config"]},
{"run":0,"category":2,"type":[19,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/properties/expected_revision"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:vectorize#/methods/vectorize/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:vectorize#/methods/vectorize/args/additionalProperties"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:vectorize#/methods/vectorize/args/properties/episode_id"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",120,"contents"],"restricted":"unresolved","targets":["method_result:Chat#/methods/Chat/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:Chat#/methods/Chat/returns/additionalProperties"]},
{"run":0,"category":0,"type":[20,960],"secret":["no",60,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:Chat#/methods/Chat/returns/properties/content"]},
{"run":0,"category":1,"type":[0,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:Chat#/methods/Chat/returns/properties/finish_reason"]},
{"run":0,"category":3,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:Chat#/methods/Chat/returns/properties/model"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:Chat#/methods/Chat/returns/properties/provider"]},
{"run":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:Chat#/methods/Chat/returns/properties/usage"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/Significance"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/Significance/additionalProperties"]},
{"run":0,"category":1,"type":[0,890],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/Significance/properties/level"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/Significance/properties/rule"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/SignificanceLevel"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/additionalProperties"]},
{"run":0,"category":1,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/properties/significance"]},
{"run":0,"secret":["unresolved",240,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_result:get_config#/methods/get_config/returns"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",230,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
{"run":0,"secret":["no",190,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/1"]},
{"run":0,"category":2,"type":[19,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/revision"]},
{"run":0,"secret":["unresolved",170,"contents"],"personal":["unresolved",760,"contents"],"restricted":"unresolved","targets":["method_result:get_doorbell#/methods/get_doorbell/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",80,"schema"],"restricted":"no","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/additionalProperties"]},
{"run":0,"category":10,"secret":["no",80,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/knowledge_paths"]},
{"run":0,"category":2,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/knowledge_paths/items"]},
{"run":0,"category":2,"type":[21,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/listener"]},
{"run":0,"category":2,"type":[4,1000],"secret":["no",10,"panel"],"personal":["unresolved",470,"panel"],"restricted":"unresolved","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/owner_key"]},
{"run":0,"category":1,"type":[22,720],"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/password_prefixes"]},
{"run":0,"category":11,"secret":["no",120,"panel"],"personal":["no",40,"panel"],"restricted":"no","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/password_prefixes/items"]},
{"run":0,"category":12,"secret":["no",60,"panel"],"personal":["unresolved",310,"panel"],"restricted":"unresolved","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/topic"]},
{"run":0,"secret":["yes",70,"contents"],"personal":["yes",160,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:get_episode#/methods/get_episode/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:get_episode#/methods/get_episode/returns/additionalProperties"]},
{"run":0,"secret":["yes",20,"contents"],"personal":["yes",70,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:get_episode#/methods/get_episode/returns/properties/episode"]},
{"run":0,"secret":["yes",50,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:get_episode#/methods/get_episode/returns/properties/episode/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_episode#/methods/get_episode/returns/properties/episode/anyOf/1"]},
{"run":0,"secret":["yes",40,"contents"],"personal":["yes",70,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:list_episodes#/methods/list_episodes/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:list_episodes#/methods/list_episodes/returns/additionalProperties"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episode_count"]},
{"run":0,"category":2,"type":[19,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episode_revision"]},
{"run":0,"secret":["yes",10,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episodes"]},
{"run":0,"secret":["yes",40,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episodes/items"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episodes_truncated"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/next_episode_id"]},
{"run":0,"secret":["yes",40,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns"]},
{"run":0,"secret":["yes",50,"contents"],"personal":["yes",410,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/additionalProperties","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/additionalProperties"]},
{"run":0,"category":0,"secret":["no",110,"panel"],"personal":["yes",780,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/content","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/content"]},
{"run":0,"category":2,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/content_hash","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/content_hash"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/created_at","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/created_at"]},
{"run":0,"category":5,"type":[9,850],"secret":["no",20,"panel"],"personal":["yes",970,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/principal_id","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/principal_id"]},
{"run":0,"category":2,"type":[19,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/push_id","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/push_id"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/relevance_score","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/relevance_score"]},
{"run":0,"category":2,"secret":["yes",90,"owner"],"personal":["yes",800,"panel"],"restricted":"yes","reasons":[0,1],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/session_genesis","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/session_genesis"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",160,"panel"],"personal":["yes",880,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/session_id","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/session_id"]},
{"run":0,"category":12,"type":[23,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/source_id","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/source_id"]},
{"run":0,"category":0,"secret":["no",20,"panel"],"personal":["yes",310,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/suggested_action","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/suggested_action"]},
{"run":0,"category":2,"type":[17,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/trigger","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/trigger"]},
{"run":0,"category":0,"type":[11,1000],"secret":["no",10,"panel"],"personal":["yes",390,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/trigger_reason","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/trigger_reason"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/additionalProperties"]},
{"run":0,"category":2,"type":[19,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/episode_revision"]},
{"run":0,"secret":["yes",40,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/knowledge"]},
{"run":0,"secret":["yes",50,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/knowledge/items"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/knowledge_count"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/knowledge_truncated"]},
{"run":0,"secret":["yes",120,"contents"],"personal":["yes",250,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:query_context#/methods/query_context/returns"]},
{"run":0,"secret":["yes",20,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:query_context#/methods/query_context/returns/$defs/ContextMatch"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",110,"schema"],"restricted":"no","targets":["method_result:query_context#/methods/query_context/returns/$defs/ContextMatch/additionalProperties"]},
{"run":0,"secret":["yes",20,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:query_context#/methods/query_context/returns/$defs/ContextMatch/properties/episode"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_context#/methods/query_context/returns/$defs/ContextMatch/properties/score"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",110,"schema"],"restricted":"no","targets":["method_result:query_context#/methods/query_context/returns/additionalProperties"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/incompatible_embeddings"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/indexed_episodes"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/more_episodes"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/next_episode_id"]},
{"run":0,"secret":["yes",30,"contents"],"personal":["yes",120,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:query_context#/methods/query_context/returns/properties/results"]},
{"run":0,"secret":["yes",50,"contents"],"personal":["yes",230,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["method_result:query_context#/methods/query_context/returns/properties/results/items"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/scanned_episodes"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/unvectorized_episodes"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns"]},
{"run":0,"category":2,"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/$defs/ConfigPublication"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/additionalProperties"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/changed"]},
{"run":0,"secret":["no",280,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/config"]},
{"run":0,"category":0,"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/diagnostic"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/publication"]},
{"run":0,"category":2,"type":[19,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/revision"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns"]},
{"run":0,"category":3,"type":[2,810],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/$defs/EmbeddingProvider"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/additionalProperties"]},
{"run":0,"category":2,"type":[19,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/config_revision"]},
{"run":0,"category":2,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/content_hash"]},
{"run":0,"category":7,"type":[13,840],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/dimensions"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/episode_id"]},
{"run":0,"category":3,"type":[2,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/model"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/provider"]},
{"run":0,"category":3,"type":[2,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/provider_model"]},
{"run":0,"category":3,"type":[24,1000],"secret":["no",10,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/vector"]},
{"run":0,"category":3,"type":[24,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/vector/items"]},
{"run":0,"secret":["yes",50,"contents"],"personal":["yes",160,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["signal:episode_committed#/signals/0/payload"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",80,"schema"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/confidence"]},
{"run":0,"category":2,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/content_hash"]},
{"run":0,"category":2,"type":[1,760],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/conversation_id"]},
{"run":0,"category":0,"secret":["no",80,"panel"],"personal":["yes",380,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:episode_committed#/signals/0/payload/properties/decision_output"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/duration_ms"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/ended_at"]},
{"run":0,"category":2,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/episode_id"]},
{"run":0,"category":1,"type":[0,940],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/exit_reason"]},
{"run":0,"category":3,"type":[8,950],"secret":["no",50,"panel"],"personal":["yes",450,"panel"],"restricted":"yes","reasons":[0,2],"targets":["signal:episode_committed#/signals/0/payload/properties/goal_text"]},
{"run":0,"category":5,"type":[9,710],"secret":["no",20,"panel"],"personal":["yes",990,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:episode_committed#/signals/0/payload/properties/on_behalf_of"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/outcome_class"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/pii_flagged"]},
{"run":0,"category":2,"type":[10,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/plugin_id"]},
{"run":0,"category":5,"type":[9,900],"secret":["no",20,"panel"],"personal":["yes",980,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:episode_committed#/signals/0/payload/properties/principal_id"]},
{"run":0,"category":0,"type":[11,1000],"secret":["no",60,"panel"],"personal":["yes",470,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:episode_committed#/signals/0/payload/properties/reasoning_summary"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/run"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/run/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/run/anyOf/1"]},
{"run":0,"category":2,"secret":["yes",70,"owner"],"personal":["yes",800,"panel"],"restricted":"yes","reasons":[0,1],"targets":["signal:episode_committed#/signals/0/payload/properties/session_genesis"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",130,"panel"],"personal":["yes",830,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:episode_committed#/signals/0/payload/properties/session_id"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/started_at"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/tools_consulted"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/tools_consulted/items"]},
{"run":0,"category":1,"type":[0,800],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["signal:episode_committed#/signals/0/payload/properties/trigger"]},
{"run":0,"secret":["yes",60,"contents"],"personal":["yes",570,"contents"],"restricted":"yes","reasons":[0,1],"targets":["signal:knowledge_committed#/signals/1/payload"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["signal:knowledge_committed#/signals/1/payload/additionalProperties"]},
{"run":0,"category":0,"secret":["no",190,"panel"],"personal":["yes",710,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:knowledge_committed#/signals/1/payload/properties/content"]},
{"run":0,"category":2,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["signal:knowledge_committed#/signals/1/payload/properties/content_hash"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["signal:knowledge_committed#/signals/1/payload/properties/created_at"]},
{"run":0,"category":5,"type":[9,930],"secret":["no",20,"panel"],"personal":["yes",980,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:knowledge_committed#/signals/1/payload/properties/principal_id"]},
{"run":0,"category":2,"type":[19,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["signal:knowledge_committed#/signals/1/payload/properties/push_id"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["signal:knowledge_committed#/signals/1/payload/properties/relevance_score"]},
{"run":0,"category":5,"secret":["yes",110,"owner"],"personal":["yes",790,"panel"],"restricted":"yes","reasons":[0,1],"targets":["signal:knowledge_committed#/signals/1/payload/properties/session_genesis"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",200,"panel"],"personal":["yes",830,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:knowledge_committed#/signals/1/payload/properties/session_id"]},
{"run":0,"category":12,"type":[23,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["signal:knowledge_committed#/signals/1/payload/properties/source_id"]},
{"run":0,"category":0,"secret":["no",40,"panel"],"personal":["yes",330,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:knowledge_committed#/signals/1/payload/properties/suggested_action"]},
{"run":0,"category":2,"type":[17,860],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["signal:knowledge_committed#/signals/1/payload/properties/trigger"]},
{"run":0,"category":0,"type":[11,1000],"secret":["no",10,"panel"],"personal":["yes",350,"panel"],"restricted":"yes","reasons":[0],"targets":["signal:knowledge_committed#/signals/1/payload/properties/trigger_reason"]},
{"run":0,"category":5,"type":[9,990],"secret":["no",20,"panel"],"personal":["yes",750,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/actor_id"]},
{"run":0,"category":12,"type":[25,990],"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/capability_id"]},
{"run":0,"category":3,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/chat_model"]},
{"run":0,"category":4,"type":[5,770],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/dedup_window_hrs"]},
{"run":0,"category":4,"type":[5,800],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/dedup_window_hrs/field_type/json_schema"]},
{"run":0,"category":2,"type":[10,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/embedding_plugin"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/embedding_queue_depth"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",10,"panel"],"personal":["no",520,"panel"],"restricted":"no","targets":["state#/fields/episode_count"]},
{"run":0,"category":2,"type":[19,1000],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["state#/fields/episode_revision"]},
{"run":0,"secret":["yes",70,"contents"],"personal":["yes",890,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/episodes"]},
{"run":0,"secret":["yes",10,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/episodes/field_type/json_schema"]},
{"run":0,"secret":["yes",40,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0,1,2],"targets":["state#/fields/episodes/field_type/json_schema/additionalProperties"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/episodes_truncated"]},
{"run":0,"category":1,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/input_type"]},
{"run":0,"category":1,"type":[0,970],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/input_type/field_type/json_schema"]},
{"run":0,"secret":["yes",80,"contents"],"personal":["yes",860,"contents"],"restricted":"yes","reasons":[0,1],"targets":["state#/fields/knowledge"]},
{"run":0,"secret":["yes",10,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,1],"targets":["state#/fields/knowledge/field_type/json_schema"]},
{"run":0,"secret":["yes",40,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,1],"targets":["state#/fields/knowledge/field_type/json_schema/additionalProperties"]},
{"run":0,"category":7,"type":[13,1000],"secret":["no",0,"panel"],"personal":["no",410,"panel"],"restricted":"no","targets":["state#/fields/knowledge_count"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/knowledge_truncated"]},
{"run":0,"category":4,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/last_vectorized_at"]},
{"run":0,"category":2,"type":[10,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/llm_plugin"]},
{"run":0,"category":1,"type":[0,740],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/nesting_policy"]},
{"run":0,"category":6,"type":[26,790],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/nesting_policy/field_type/json_schema"]},
{"run":0,"category":1,"type":[0,910],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/output_dtype"]},
{"run":0,"category":6,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/output_dtype/field_type/json_schema"]},
{"run":0,"category":1,"type":[0,870],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/qdrant_collection"]},
{"run":0,"category":7,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/queue_alert_threshold"]},
{"run":0,"category":7,"type":[13,710],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/queue_alert_threshold/field_type/json_schema"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/reasoning_active"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/running"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/significance"]},
{"run":0,"category":1,"type":[0,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/significance/field_type/object/level"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/significance/field_type/object/rule"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/vector_dims"]},
{"run":0,"category":2,"type":[14,710],"secret":["no",20,"model"],"personal":["no",160,"model"],"restricted":"no","targets":["state#/fields/vector_id"]},
{"run":0,"category":9,"type":[18,770],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/vectorization_enabled"]}
]}"####,
    }
}
// End source-owned Jev field context.
