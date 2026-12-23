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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5dd46c7c7c16d020b73d34c2a65e810a4e90c97d03cbf69485dd5acd78729202","unstructured":"yes"} */ pub role: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"48fb6d69cb9fc49bc637fab6db9dd420a60945a4f87b163e73ad22c47a0e7614","unstructured":"yes"} */ pub content: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"32a045aa7fa24cd50469d8e863905fee55f680fc984ff3c65f6720d1458f8f22","unstructured":"yes"} */ #[serde(default = "default_embedding_plugin")]
    #[schemars(extend("const" = DEFAULT_EMBEDDING_PLUGIN))]
    pub embedding_plugin: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d4489e1ecaa38bc0136bf6e8312405c313953306c95ae0035d0c8ed6c656098","unstructured":"yes"} */ #[serde(default = "default_collection")]
    /// Reserved legacy collection label; no Qdrant episode index is implemented.
    #[schemars(extend("const" = DEFAULT_COLLECTION), extend("readOnly" = true))]
    pub qdrant_collection: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02be309cb483c6e0cb3cc4dd685b738ffb15d4778485cfb6c1949c56f3ef470a","unstructured":"no"} */ #[serde(default)]
    pub vector_dims: MatryoshkaDim,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d64ae79099025737f35b80812fc27a815c7abe48c626f6f46f75da189abb4ad3","unstructured":"unresolved"} */ #[serde(default)]
    #[schemars(extend("const" = "float"))]
    pub output_dtype: OutputDtype,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63866479828bc16123ebe9c4ad815963588cd9ab3534b3d3fda71785359608c6","unstructured":"unresolved"} */ #[serde(default)]
    #[schemars(extend("const" = "document"))]
    pub input_type: InputType,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88848f5ac32efd54322ff3904f0b764d288998647eab176cee9b17152dfa2fd0","unstructured":"no"} */ #[serde(default = "default_dedup_window_hrs")]
    /// Reserved legacy value; content-based episode merging is not implemented.
    #[schemars(extend("const" = DEFAULT_DEDUP_WINDOW_HRS), extend("readOnly" = true))]
    pub dedup_window_hrs: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b96497cef6ba8bdea7f94ef9399c5eb6833c3fef046863aaf1581642ce1bf9a","unstructured":"no"} */ #[serde(default = "default_queue_alert_threshold")]
    /// Reserved legacy value; vectorization is explicitly invoked, without a queue.
    #[schemars(extend("const" = DEFAULT_QUEUE_ALERT_THRESHOLD), extend("readOnly" = true))]
    pub queue_alert_threshold: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e20339b130fe7a5e00cdb88c42935496f16349e6dc90f7c50d54bca173928986","unstructured":"unresolved"} */ #[serde(default)]
    /// Reserved legacy value; each completed native Chat creates one episode.
    #[schemars(extend("const" = "flat"), extend("readOnly" = true))]
    pub nesting_policy: NestingPolicy,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7be4c24bff5c9331bfcbb0d05a16ae8a238d89426ec8d6bf184417a13fc31d18","unstructured":"no"} */ #[serde(default = "default_true")]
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
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"d19d84845ff854466e269ada2d623aecdbc5194d7a66a660fefa9c20f7c26f23","unstructured":"yes"} */ #[schemars(description = "Verified principal that executed this episode [PII]", extend("readOnly" = true))]
    pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8270","chunk_sha256":"8e1f54bbb5eb28ef399132546686d5d39a5f5bfca30af17bfebfdbbbc10a1af6","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b3fa5ff209d817730f68662bc16ba9a0d82c82f6eea7305cd80718aab075e6ce","unstructured":"yes"} */ #[schemars(description = "Verified identity session that executed this episode [PII]", extend("readOnly" = true))]
    pub session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"517276ac2a2fb7e01142e907cafbaaf71af7a249a6095dec072adb16cbf86c84","unstructured":"yes"} */ #[schemars(description = "Immutable verified session genesis binding [PII]", extend("readOnly" = true))]
    pub session_genesis: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4893cb4826aa7febb76f6a19211bd57037f190713e500c0a580f8c80d7a9742b","unstructured":"yes"} */ #[schemars(description = "Verified principal on whose behalf the episode ran [PII]", extend("readOnly" = true))]
    pub on_behalf_of: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_152","chunk_sha256":"e3f7948e32a1a6f475ea49bdcbc62a814b24588411fc620cbc36cc38a0f0e360","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"c7cd7966ba3baa17fd4d44232248f2e25f5f503629bcd07d5a0aba66b40d4e30","unstructured":"unresolved"} */ #[schemars(
        description = "Unique ID (UUID v7 for time-ordering)",
        example = &"01912abc-def0-7abc-8def-0123456789ab",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.episode-id@v1")
    )]
    pub episode_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b84ddb10a8b6c34a4203c25d9b6adb171f9074b3c2d318c34150f7252fb01346","unstructured":"yes"} */ #[schemars(
        description = "ISO-8601 timestamp of reasoning entry",
        example = &"2025-05-29T14:30:00Z",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.started-at@v1")
    )]
    pub started_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"09a8625d30f8e76adc614106e31367eaa4335a95087519d5484c5478566264c6","unstructured":"yes"} */ #[schemars(
        description = "ISO-8601 timestamp of reasoning exit",
        example = &"2025-05-29T14:30:05Z",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.ended-at@v1")
    )]
    pub ended_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51c8810a331ce82b72b45ba95443ed83baf8d322f8f28be322fd4c05726d29d9","unstructured":"no"} */ #[schemars(
        description = "Wall-clock duration in milliseconds",
        example = 5000,
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.duration-ms@v1")
    )]
    pub duration_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e05be5c655d4b262b73e85fcfa327c353e5b18f17b50c9c97d44abbeb0da3bb","unstructured":"unresolved"} */ #[schemars(
        description = "What caused reasoning to start",
        example = &"goal",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.trigger@v1")
    )]
    pub trigger: Trigger,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"56d963088ba96e0d9e460ff152766a07d64ca79dfb33ab2a08cb1fe342648d3a","unstructured":"no"} */ #[schemars(
        description = "What ended reasoning",
        example = &"tool_call",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.exit-reason@v1")
    )]
    pub exit_reason: ExitReason,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"f57a93b0d8a5e58cd17c9f20d103ffecf1451605c5820f2b108c76c52f61489a","unstructured":"yes"} */ #[schemars(
        description = "High-level goal or prompt active at episode start [PII]",
        example = &"Configure VLAN isolation for tenant-3",
        extend("readOnly" = true),
        extend("x-opdbus-private" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.goal-text@v1")
    )]
    pub goal_text: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b165780e3f0b5bf6c5149631899bc333b004a3bfe49390cbfd1dc6861f703385","unstructured":"yes"} */ #[schemars(
        description = "Compact natural-language summary of reasoning — primary embedding input [PII]",
        example = &"Evaluated 3 bridge configs, chose br-tenant3 for isolation",
        extend("readOnly" = true),
        extend("x-opdbus-private" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.reasoning-summary@v1")
    )]
    pub reasoning_summary: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"def8ea2bf938b0275115bdb6b99fc94c1a1d56065349a5f8c5fa8021d70992d4","unstructured":"yes"} */ #[serde(default)]
    #[schemars(
        description = "Ordered list of tools/plugins/MCP calls made during the episode",
        example = &["ovs_list_bridges", "ovs_create_bridge"],
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.tools-consulted@v1")
    )]
    pub tools_consulted: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_459","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1abdc740ebaf49859cea8ad4dd62172a2bf6a455110fba9d06b7d8143c987009","unstructured":"yes"} */ #[schemars(
        description = "The decision, plan, or action the episode produced [PII]",
        example = &"Create br-tenant3 with VLAN 103 tagged ports",
        extend("readOnly" = true),
        extend("x-opdbus-private" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.decision-output@v1")
    )]
    pub decision_output: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cba7d2b3ca0877892ded80f8fac56d685d239164641a018f1759df95251819ff","unstructured":"no"} */ #[schemars(
        description = "Classification of episode outcome. goal_achieved/config_set/task_scheduled => Signal significance",
        example = &"config_set",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.outcome-class@v1")
    )]
    pub outcome_class: OutcomeClass,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_34","chunk_sha256":"a675f989e20ea1b11c9405ea72712c5628896d8625a065179d6f44150bdc2ed7","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"ce7dc85cf380f5f2a8a68fa8fe32283b9b7015f678534d40efaedf226923acec","unstructured":"no"} */ #[schemars(
        range(min = 0.0, max = 1.0),
        description = "Optional confidence 0.0-1.0 if the model emits one",
        example = 0.87,
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.confidence@v1")
    )]
    pub confidence: Option<f64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"301d275b486944e94cd503dd59e3072869151a3c5880ae24983c7496325fae5f","unstructured":"yes"} */ #[schemars(
        description = "Plugin that owns the context being reasoned about",
        example = &"ovsdb_bridge",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.plugin-id@v1")
    )]
    pub plugin_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4841db966a55d30f694ddae73b4ac10e1aba19656a16d4e8baf6b594c853e444","unstructured":"yes"} */ #[schemars(
        description = "Groups episodes belonging to the same high-level task chain",
        example = &"vlan-isolation-task-3",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.conversation-id@v1")
    )]
    pub conversation_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"5dc2354320816e71f44ef6a3aac33c34d82a98a02534b3af4e68a5ecad4d00cc","unstructured":"yes"} */ #[schemars(
        description = "SHA-256 of the typed serialized episode with content_hash set to the empty string; validates immutable episode content and embedding updates",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.content-hash@v1")
    )]
    pub content_hash: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2017","chunk_sha256":"f42524da49ef10f5510b3c83e01a5c48a450c3bffde799c592369b8bed311390","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f73469ba4fc6c605daf6be7bb7b12097a3ca6e3490558a3813ad7ff182d05ba5","unstructured":"unresolved"} */ #[serde(default = "default_false")]
    #[schemars(
        description = "If true, goal_text, reasoning_summary and decision_output are omitted before embedding. Native Chat sets this conservatively; no PII classifier or release workflow is implemented",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.pii-flagged@v1")
    )]
    pub pii_flagged: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36a6d001c5a151df7d45aa405399cb1a1a569a308181e1b3124495ad50351702","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"dacf2bd45e2e74aee0b84f7844bf5c20d782936673932d0c1295f0cb159e3421","unstructured":"yes"} */ /// `plugin.method`.
    pub method: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2aa6b38335fac7e9fe52fdfa167485f79d76f8156dc4e0fd0e2ec79c045d4820","unstructured":"no"} */ pub ok: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ddf052050d7fd5378dd3ec2ff0846c7126352968a8f907fbb65bfe2ee4358b7","unstructured":"no"} */ pub duration_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b8990782bf368be51c2423eb8cacd3a54ca7349f7891f629e5912ff76fa44414","unstructured":"yes"} */ /// Refusal or error, bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The run record an event-triggered agent commits with its episode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"359eda8dccbc2fb4ca369578507c2aca5ffdaa869f49a9f0e9c94f660676d8c5","unstructured":"unresolved"} */ pub status: RunStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"964257595eb58e23df10054264833d6d6230b6410d720baefd7631bbf4c71770","unstructured":"yes"} */ pub trigger_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f26412aec08308f5acd8519bf0cc869ac47cce5944acd1f01dd379fb9906bff","unstructured":"yes"} */ /// blake3 digest of the triggering topic (the topic itself may be data).
    pub topic_ref: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2859a1705d3afc85625eb4ea45989e9963547f55168a515b0a4d2cf98e4b251e","unstructured":"no"} */ pub queued_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42e0265c812b4a14cbfed0b1370d12301083c8880fbde204eccbb88283eb2da0","unstructured":"no"} */ pub duration_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5616ca940f0b8f2b7db334003460953c8a7a9ff7ab866bd04b00018775058b3f","unstructured":"no"} */ pub tokens_in: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"91efe273bf69d7c9634b78b8afc9be5c7061dab5b89137bd69ce526ee64e2b20","unstructured":"no"} */ pub tokens_out: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b05e7a15199274d2fe7f1712f9c750b211d7b8231a626015d3d1c6fbef23045b","unstructured":"yes"} */ #[serde(default)]
    pub actions: Vec<RunAction>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8b303eb343ef9ca1e9a4631e16236f7be2af92c9a017819b7a61e6b18f483e19","unstructured":"yes"} */ /// Why the run ended other than `succeeded`, bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Significance {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0bd7a0b8f436978e51b852db82710c59783c39f1823109d5bc0c153bc8b1880","unstructured":"no"} */ #[schemars(
        description = "Reasoning episodes are always at least Contextual. goal_achieved/config_set/task_scheduled => Signal",
        example = &"Signal",
        extend("readOnly" = true),
        extend("default" = &"Contextual"),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.significance-level@v1")
    )]
    pub level: SignificanceLevel,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be0088a26f0d04974b9747480439648eed61c70828f1bdbbc9dd47685a833589","unstructured":"yes"} */ #[schemars(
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
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"a3b8a6e8262295eac3ac1a88c07d9d4d324aaef254d6c12993b15440e81b0917","unstructured":"yes"} */ #[schemars(description = "Verified principal this push belongs to [PII]", extend("readOnly" = true))]
    pub principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2577","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"af6d611a490a07565f67241e4a1dc208f3d8042c100736b7c3c705752895d8ea","unstructured":"yes"} */ #[schemars(description = "Verified identity session this push belongs to [PII]", extend("readOnly" = true))]
    pub session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fa5dbfc2419dd87e567479632ebed6c21b10355d844c385d78e679a6340b7dc","unstructured":"yes"} */ #[schemars(description = "Immutable verified session genesis binding [PII]", extend("readOnly" = true))]
    pub session_genesis: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b255af9c060182f4832160a2dc5d9b4aab3a3a0231689f875955662fd0958908","unstructured":"yes"} */ #[schemars(
        description = "Durable push id: the zero-padded scope revision that committed it, so ids order by commit",
        example = &"00000000000000000042",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.push-id@v1")
    )]
    pub push_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"237aa442e062c1ea24e5a63ef64948d6478ce5caee758f2d15d7c19549f1d16f","unstructured":"yes"} */ #[schemars(
        description = "Context-engine push id (idempotency key across retries)",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.source-id@v1")
    )]
    pub source_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_814","chunk_sha256":"e330286ea2ad2e1fc6de67a720d93a133016c3e6645456e4932bafb556a5b4b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"8dcfe5d57dec285456281d3a1a8caec9a449ccb3fbbfe624318e512a301bdce1","unstructured":"yes"} */ #[schemars(
        description = "ISO-8601 time the context engine produced the push",
        example = &"2026-09-19T14:30:00Z",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.created-at@v1")
    )]
    pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f29339eabe66b000922cc924aacea2993547ba2f6ee61aa2c3d728353eddaa0","unstructured":"yes"} */ #[schemars(
        description = "What triggered the push (context engine trigger name)",
        example = &"ErrorAssistance",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.trigger@v1")
    )]
    pub trigger: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25912c48bbbf0aaa3201a1c528888747ba693ee5ac27499b3be2d2c2d71c2f32","unstructured":"yes"} */ #[schemars(
        description = "Why the engine pushed it [PII]",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.trigger-reason@v1")
    )]
    pub trigger_reason: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_5","chunk_sha256":"f5475036676c43e0513e903433a9796f37baafe328dcc7982e6d912bac3f6e63","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"06197180addb03c2719cd7b66f584587c04c79aba5566422168e3773f6b8c6c2","unstructured":"no"} */ #[schemars(
        range(min = 0.0, max = 1.0),
        description = "Engine relevance score 0.0-1.0",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.relevance@v1")
    )]
    pub relevance_score: f64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"f633bdb685b643982586882db172724115fd809740601efd9a10a5d1beeb6233","unstructured":"yes"} */ #[schemars(
        with = "serde_json::Value",
        description = "Typed knowledge content as the engine emitted it [PII]",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.content@v1")
    )]
    pub content: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7dc8943153e20c8b065d59f9ecdcab65289776b2bde1c9129532a5006a9fcd3b","unstructured":"yes"} */ #[schemars(
        description = "Suggested next action, when the engine proposed one [PII]",
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.software.plugin.ctl-plane-chatbot.knowledge.suggested-action@v1")
    )]
    pub suggested_action: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_16","chunk_sha256":"87f1cb943e4777ec3eae8c92177282f88164c7a8ba7b833922ed075bb13efb28","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"261e06e575d7ab5cd619550821a1ebc92a4ac3d034c58cdf0fb2bcbf3084211b","unstructured":"no"} */ #[schemars(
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
        annotations_json: r####"{
"group#5dd46c7c7c16d020b73d34c2a65e810a4e90c97d03cbf69485dd5acd78729202":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5dd46c7c7c16d020b73d34c2a65e810a4e90c97d03cbf69485dd5acd78729202","unstructured":"yes","targets":["method_input:Chat#/methods/Chat/args/$defs/ChatMessage/properties/role"]},
"group#48fb6d69cb9fc49bc637fab6db9dd420a60945a4f87b163e73ad22c47a0e7614":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"48fb6d69cb9fc49bc637fab6db9dd420a60945a4f87b163e73ad22c47a0e7614","unstructured":"yes","targets":["method_input:Chat#/methods/Chat/args/$defs/ChatMessage/properties/content"]},
"group#32a045aa7fa24cd50469d8e863905fee55f680fc984ff3c65f6720d1458f8f22":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"32a045aa7fa24cd50469d8e863905fee55f680fc984ff3c65f6720d1458f8f22","unstructured":"yes","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/embedding_plugin","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/embedding_plugin","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/embedding_plugin"]},
"group#5d4489e1ecaa38bc0136bf6e8312405c313953306c95ae0035d0c8ed6c656098":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d4489e1ecaa38bc0136bf6e8312405c313953306c95ae0035d0c8ed6c656098","unstructured":"yes","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/qdrant_collection","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/qdrant_collection","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/qdrant_collection"]},
"group#02be309cb483c6e0cb3cc4dd685b738ffb15d4778485cfb6c1949c56f3ef470a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02be309cb483c6e0cb3cc4dd685b738ffb15d4778485cfb6c1949c56f3ef470a","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/vector_dims","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/vector_dims","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/vector_dims"]},
"group#d64ae79099025737f35b80812fc27a815c7abe48c626f6f46f75da189abb4ad3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d64ae79099025737f35b80812fc27a815c7abe48c626f6f46f75da189abb4ad3","unstructured":"unresolved","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/output_dtype","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/output_dtype","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/output_dtype"]},
"group#63866479828bc16123ebe9c4ad815963588cd9ab3534b3d3fda71785359608c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63866479828bc16123ebe9c4ad815963588cd9ab3534b3d3fda71785359608c6","unstructured":"unresolved","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/input_type","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/input_type","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/input_type"]},
"group#88848f5ac32efd54322ff3904f0b764d288998647eab176cee9b17152dfa2fd0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88848f5ac32efd54322ff3904f0b764d288998647eab176cee9b17152dfa2fd0","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/dedup_window_hrs","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/dedup_window_hrs","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/dedup_window_hrs"]},
"group#3b96497cef6ba8bdea7f94ef9399c5eb6833c3fef046863aaf1581642ce1bf9a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b96497cef6ba8bdea7f94ef9399c5eb6833c3fef046863aaf1581642ce1bf9a","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/queue_alert_threshold","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/queue_alert_threshold","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/queue_alert_threshold"]},
"group#e20339b130fe7a5e00cdb88c42935496f16349e6dc90f7c50d54bca173928986":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e20339b130fe7a5e00cdb88c42935496f16349e6dc90f7c50d54bca173928986","unstructured":"unresolved","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/nesting_policy","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/nesting_policy","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/nesting_policy"]},
"group#7be4c24bff5c9331bfcbb0d05a16ae8a238d89426ec8d6bf184417a13fc31d18":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7be4c24bff5c9331bfcbb0d05a16ae8a238d89426ec8d6bf184417a13fc31d18","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/properties/vectorization_enabled","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/properties/vectorization_enabled","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/properties/vectorization_enabled"]},
"group#d19d84845ff854466e269ada2d623aecdbc5194d7a66a660fefa9c20f7c26f23":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"d19d84845ff854466e269ada2d623aecdbc5194d7a66a660fefa9c20f7c26f23","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/principal_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/principal_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/principal_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/principal_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/principal_id"]},
"group#b3fa5ff209d817730f68662bc16ba9a0d82c82f6eea7305cd80718aab075e6ce":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8270","chunk_sha256":"8e1f54bbb5eb28ef399132546686d5d39a5f5bfca30af17bfebfdbbbc10a1af6","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b3fa5ff209d817730f68662bc16ba9a0d82c82f6eea7305cd80718aab075e6ce","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/session_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/session_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/session_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/session_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/session_id"]},
"group#517276ac2a2fb7e01142e907cafbaaf71af7a249a6095dec072adb16cbf86c84":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"517276ac2a2fb7e01142e907cafbaaf71af7a249a6095dec072adb16cbf86c84","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/session_genesis","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/session_genesis","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/session_genesis","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/session_genesis","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/session_genesis"]},
"group#4893cb4826aa7febb76f6a19211bd57037f190713e500c0a580f8c80d7a9742b":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4893cb4826aa7febb76f6a19211bd57037f190713e500c0a580f8c80d7a9742b","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/on_behalf_of","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/on_behalf_of","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/on_behalf_of","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/on_behalf_of","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/on_behalf_of"]},
"group#c7cd7966ba3baa17fd4d44232248f2e25f5f503629bcd07d5a0aba66b40d4e30":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_152","chunk_sha256":"e3f7948e32a1a6f475ea49bdcbc62a814b24588411fc620cbc36cc38a0f0e360","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"c7cd7966ba3baa17fd4d44232248f2e25f5f503629bcd07d5a0aba66b40d4e30","unstructured":"unresolved","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/episode_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/episode_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/episode_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/episode_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/episode_id"]},
"group#b84ddb10a8b6c34a4203c25d9b6adb171f9074b3c2d318c34150f7252fb01346":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b84ddb10a8b6c34a4203c25d9b6adb171f9074b3c2d318c34150f7252fb01346","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/started_at","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/started_at","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/started_at","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/started_at","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/started_at"]},
"group#09a8625d30f8e76adc614106e31367eaa4335a95087519d5484c5478566264c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"09a8625d30f8e76adc614106e31367eaa4335a95087519d5484c5478566264c6","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/ended_at","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/ended_at","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/ended_at","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/ended_at","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/ended_at"]},
"group#51c8810a331ce82b72b45ba95443ed83baf8d322f8f28be322fd4c05726d29d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51c8810a331ce82b72b45ba95443ed83baf8d322f8f28be322fd4c05726d29d9","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/duration_ms","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/duration_ms","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/duration_ms","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/duration_ms","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/duration_ms"]},
"group#8e05be5c655d4b262b73e85fcfa327c353e5b18f17b50c9c97d44abbeb0da3bb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e05be5c655d4b262b73e85fcfa327c353e5b18f17b50c9c97d44abbeb0da3bb","unstructured":"unresolved","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/trigger","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/trigger","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/trigger","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/trigger","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/trigger"]},
"group#56d963088ba96e0d9e460ff152766a07d64ca79dfb33ab2a08cb1fe342648d3a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"56d963088ba96e0d9e460ff152766a07d64ca79dfb33ab2a08cb1fe342648d3a","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/exit_reason","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/exit_reason","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/exit_reason","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/exit_reason","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/exit_reason"]},
"group#f57a93b0d8a5e58cd17c9f20d103ffecf1451605c5820f2b108c76c52f61489a":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"f57a93b0d8a5e58cd17c9f20d103ffecf1451605c5820f2b108c76c52f61489a","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/goal_text","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/goal_text","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/goal_text","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/goal_text","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/goal_text"]},
"group#b165780e3f0b5bf6c5149631899bc333b004a3bfe49390cbfd1dc6861f703385":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b165780e3f0b5bf6c5149631899bc333b004a3bfe49390cbfd1dc6861f703385","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/reasoning_summary","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/reasoning_summary","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/reasoning_summary","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/reasoning_summary","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/reasoning_summary"]},
"group#def8ea2bf938b0275115bdb6b99fc94c1a1d56065349a5f8c5fa8021d70992d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"def8ea2bf938b0275115bdb6b99fc94c1a1d56065349a5f8c5fa8021d70992d4","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/tools_consulted","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/tools_consulted","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/tools_consulted","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/tools_consulted","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/tools_consulted"]},
"group#1abdc740ebaf49859cea8ad4dd62172a2bf6a455110fba9d06b7d8143c987009":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_459","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1abdc740ebaf49859cea8ad4dd62172a2bf6a455110fba9d06b7d8143c987009","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/decision_output","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/decision_output","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/decision_output","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/decision_output","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/decision_output"]},
"group#cba7d2b3ca0877892ded80f8fac56d685d239164641a018f1759df95251819ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cba7d2b3ca0877892ded80f8fac56d685d239164641a018f1759df95251819ff","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/outcome_class","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/outcome_class","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/outcome_class","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/outcome_class","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/outcome_class"]},
"group#ce7dc85cf380f5f2a8a68fa8fe32283b9b7015f678534d40efaedf226923acec":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_34","chunk_sha256":"a675f989e20ea1b11c9405ea72712c5628896d8625a065179d6f44150bdc2ed7","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"ce7dc85cf380f5f2a8a68fa8fe32283b9b7015f678534d40efaedf226923acec","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/confidence","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/confidence","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/confidence","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/confidence","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/confidence"]},
"group#301d275b486944e94cd503dd59e3072869151a3c5880ae24983c7496325fae5f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"301d275b486944e94cd503dd59e3072869151a3c5880ae24983c7496325fae5f","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/plugin_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/plugin_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/plugin_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/plugin_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/plugin_id"]},
"group#4841db966a55d30f694ddae73b4ac10e1aba19656a16d4e8baf6b594c853e444":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4841db966a55d30f694ddae73b4ac10e1aba19656a16d4e8baf6b594c853e444","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/conversation_id","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/conversation_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/conversation_id","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/conversation_id","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/conversation_id"]},
"group#5dc2354320816e71f44ef6a3aac33c34d82a98a02534b3af4e68a5ecad4d00cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"5dc2354320816e71f44ef6a3aac33c34d82a98a02534b3af4e68a5ecad4d00cc","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/content_hash","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/content_hash","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/content_hash","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/content_hash","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/content_hash"]},
"group#f73469ba4fc6c605daf6be7bb7b12097a3ca6e3490558a3813ad7ff182d05ba5":{"direct_pii":"no","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2017","chunk_sha256":"f42524da49ef10f5510b3c83e01a5c48a450c3bffde799c592369b8bed311390","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f73469ba4fc6c605daf6be7bb7b12097a3ca6e3490558a3813ad7ff182d05ba5","unstructured":"unresolved","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/pii_flagged","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/pii_flagged","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/pii_flagged","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/pii_flagged","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/pii_flagged"]},
"group#36a6d001c5a151df7d45aa405399cb1a1a569a308181e1b3124495ad50351702":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36a6d001c5a151df7d45aa405399cb1a1a569a308181e1b3124495ad50351702","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/run","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/run","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/run","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/run","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/run"]},
"group#dacf2bd45e2e74aee0b84f7844bf5c20d782936673932d0c1295f0cb159e3421":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"dacf2bd45e2e74aee0b84f7844bf5c20d782936673932d0c1295f0cb159e3421","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/properties/method","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/properties/method","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/properties/method","method_result:query_context#/methods/query_context/returns/$defs/RunAction/properties/method","signal:episode_committed#/signals/0/payload/$defs/RunAction/properties/method","state#/fields/episodes/field_type/json_schema/$defs/RunAction/properties/method"]},
"group#2aa6b38335fac7e9fe52fdfa167485f79d76f8156dc4e0fd0e2ec79c045d4820":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2aa6b38335fac7e9fe52fdfa167485f79d76f8156dc4e0fd0e2ec79c045d4820","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/properties/ok","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/properties/ok","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/properties/ok","method_result:query_context#/methods/query_context/returns/$defs/RunAction/properties/ok","signal:episode_committed#/signals/0/payload/$defs/RunAction/properties/ok","state#/fields/episodes/field_type/json_schema/$defs/RunAction/properties/ok"]},
"group#8ddf052050d7fd5378dd3ec2ff0846c7126352968a8f907fbb65bfe2ee4358b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ddf052050d7fd5378dd3ec2ff0846c7126352968a8f907fbb65bfe2ee4358b7","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/properties/duration_ms","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/properties/duration_ms","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/properties/duration_ms","method_result:query_context#/methods/query_context/returns/$defs/RunAction/properties/duration_ms","signal:episode_committed#/signals/0/payload/$defs/RunAction/properties/duration_ms","state#/fields/episodes/field_type/json_schema/$defs/RunAction/properties/duration_ms"]},
"group#b8990782bf368be51c2423eb8cacd3a54ca7349f7891f629e5912ff76fa44414":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b8990782bf368be51c2423eb8cacd3a54ca7349f7891f629e5912ff76fa44414","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/properties/error","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/properties/error","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/properties/error","method_result:query_context#/methods/query_context/returns/$defs/RunAction/properties/error","signal:episode_committed#/signals/0/payload/$defs/RunAction/properties/error","state#/fields/episodes/field_type/json_schema/$defs/RunAction/properties/error"]},
"group#359eda8dccbc2fb4ca369578507c2aca5ffdaa869f49a9f0e9c94f660676d8c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"359eda8dccbc2fb4ca369578507c2aca5ffdaa869f49a9f0e9c94f660676d8c5","unstructured":"unresolved","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/status","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/status","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/status","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/status","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/status","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/status"]},
"group#964257595eb58e23df10054264833d6d6230b6410d720baefd7631bbf4c71770":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"964257595eb58e23df10054264833d6d6230b6410d720baefd7631bbf4c71770","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/trigger_id","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/trigger_id","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/trigger_id","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/trigger_id","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/trigger_id","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/trigger_id"]},
"group#5f26412aec08308f5acd8519bf0cc869ac47cce5944acd1f01dd379fb9906bff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f26412aec08308f5acd8519bf0cc869ac47cce5944acd1f01dd379fb9906bff","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/topic_ref","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/topic_ref","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/topic_ref","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/topic_ref","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/topic_ref","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/topic_ref"]},
"group#2859a1705d3afc85625eb4ea45989e9963547f55168a515b0a4d2cf98e4b251e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2859a1705d3afc85625eb4ea45989e9963547f55168a515b0a4d2cf98e4b251e","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/queued_ms","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/queued_ms","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/queued_ms","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/queued_ms","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/queued_ms","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/queued_ms"]},
"group#42e0265c812b4a14cbfed0b1370d12301083c8880fbde204eccbb88283eb2da0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42e0265c812b4a14cbfed0b1370d12301083c8880fbde204eccbb88283eb2da0","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/duration_ms","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/duration_ms","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/duration_ms","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/duration_ms","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/duration_ms","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/duration_ms"]},
"group#5616ca940f0b8f2b7db334003460953c8a7a9ff7ab866bd04b00018775058b3f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5616ca940f0b8f2b7db334003460953c8a7a9ff7ab866bd04b00018775058b3f","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/tokens_in","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/tokens_in","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/tokens_in","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/tokens_in","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/tokens_in","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/tokens_in"]},
"group#91efe273bf69d7c9634b78b8afc9be5c7061dab5b89137bd69ce526ee64e2b20":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"91efe273bf69d7c9634b78b8afc9be5c7061dab5b89137bd69ce526ee64e2b20","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/tokens_out","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/tokens_out","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/tokens_out","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/tokens_out","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/tokens_out","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/tokens_out"]},
"group#b05e7a15199274d2fe7f1712f9c750b211d7b8231a626015d3d1c6fbef23045b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b05e7a15199274d2fe7f1712f9c750b211d7b8231a626015d3d1c6fbef23045b","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/actions","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/actions","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/actions","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/actions","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/actions","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/actions"]},
"group#8b303eb343ef9ca1e9a4631e16236f7be2af92c9a017819b7a61e6b18f483e19":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8b303eb343ef9ca1e9a4631e16236f7be2af92c9a017819b7a61e6b18f483e19","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/reason","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/reason","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/reason","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/reason","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/reason","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/reason"]},
"group#f0bd7a0b8f436978e51b852db82710c59783c39f1823109d5bc0c153bc8b1880":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0bd7a0b8f436978e51b852db82710c59783c39f1823109d5bc0c153bc8b1880","unstructured":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/Significance/properties/level"]},
"group#be0088a26f0d04974b9747480439648eed61c70828f1bdbbc9dd47685a833589":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be0088a26f0d04974b9747480439648eed61c70828f1bdbbc9dd47685a833589","unstructured":"yes","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/Significance/properties/rule"]},
"group#a3b8a6e8262295eac3ac1a88c07d9d4d324aaef254d6c12993b15440e81b0917":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"a3b8a6e8262295eac3ac1a88c07d9d4d324aaef254d6c12993b15440e81b0917","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/principal_id","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/principal_id"]},
"group#af6d611a490a07565f67241e4a1dc208f3d8042c100736b7c3c705752895d8ea":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2577","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"af6d611a490a07565f67241e4a1dc208f3d8042c100736b7c3c705752895d8ea","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/session_id","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/session_id"]},
"group#1fa5dbfc2419dd87e567479632ebed6c21b10355d844c385d78e679a6340b7dc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fa5dbfc2419dd87e567479632ebed6c21b10355d844c385d78e679a6340b7dc","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/session_genesis","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/session_genesis"]},
"group#b255af9c060182f4832160a2dc5d9b4aab3a3a0231689f875955662fd0958908":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b255af9c060182f4832160a2dc5d9b4aab3a3a0231689f875955662fd0958908","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/push_id","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/push_id"]},
"group#237aa442e062c1ea24e5a63ef64948d6478ce5caee758f2d15d7c19549f1d16f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"237aa442e062c1ea24e5a63ef64948d6478ce5caee758f2d15d7c19549f1d16f","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/source_id","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/source_id"]},
"group#8dcfe5d57dec285456281d3a1a8caec9a449ccb3fbbfe624318e512a301bdce1":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_814","chunk_sha256":"e330286ea2ad2e1fc6de67a720d93a133016c3e6645456e4932bafb556a5b4b0","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"8dcfe5d57dec285456281d3a1a8caec9a449ccb3fbbfe624318e512a301bdce1","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/created_at","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/created_at"]},
"group#2f29339eabe66b000922cc924aacea2993547ba2f6ee61aa2c3d728353eddaa0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f29339eabe66b000922cc924aacea2993547ba2f6ee61aa2c3d728353eddaa0","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/trigger","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/trigger"]},
"group#25912c48bbbf0aaa3201a1c528888747ba693ee5ac27499b3be2d2c2d71c2f32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25912c48bbbf0aaa3201a1c528888747ba693ee5ac27499b3be2d2c2d71c2f32","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/trigger_reason","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/trigger_reason"]},
"group#06197180addb03c2719cd7b66f584587c04c79aba5566422168e3773f6b8c6c2":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_5","chunk_sha256":"f5475036676c43e0513e903433a9796f37baafe328dcc7982e6d912bac3f6e63","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"06197180addb03c2719cd7b66f584587c04c79aba5566422168e3773f6b8c6c2","unstructured":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/relevance_score","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/relevance_score"]},
"group#f633bdb685b643982586882db172724115fd809740601efd9a10a5d1beeb6233":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"f633bdb685b643982586882db172724115fd809740601efd9a10a5d1beeb6233","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/content","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/content"]},
"group#7dc8943153e20c8b065d59f9ecdcab65289776b2bde1c9129532a5006a9fcd3b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7dc8943153e20c8b065d59f9ecdcab65289776b2bde1c9129532a5006a9fcd3b","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/suggested_action","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/suggested_action"]},
"group#261e06e575d7ab5cd619550821a1ebc92a4ac3d034c58cdf0fb2bcbf3084211b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_16","chunk_sha256":"87f1cb943e4777ec3eae8c92177282f88164c7a8ba7b833922ed075bb13efb28","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"261e06e575d7ab5cd619550821a1ebc92a4ac3d034c58cdf0fb2bcbf3084211b","unstructured":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/properties/content_hash","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/properties/content_hash"]},
"group#ce73f98db9c8c92646f7e264605a9acc60af8d0ee3a03c9aa790bf33082d3d64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ce73f98db9c8c92646f7e264605a9acc60af8d0ee3a03c9aa790bf33082d3d64","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#c61be4b9b40b043125609345257729b64bab9bafeb6e484fa904b6ba58a3f153":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c61be4b9b40b043125609345257729b64bab9bafeb6e484fa904b6ba58a3f153","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/revision"]},
"group#d0925894489365f8c524b89c08803008f0cdfa0d0b50dcf55a6247197d82ce61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0925894489365f8c524b89c08803008f0cdfa0d0b50dcf55a6247197d82ce61","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/properties/expected_revision"]},
"group#08e0207ebf248b86554ed68b1f630a3ab46f7afdb4f82a735f2374d7394cca5c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"08e0207ebf248b86554ed68b1f630a3ab46f7afdb4f82a735f2374d7394cca5c","unstructured":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/changed"]},
"group#6fc23b09c02653add32fa1e96e70133ddb60522cfb215a712dd8d93a3b577e25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6fc23b09c02653add32fa1e96e70133ddb60522cfb215a712dd8d93a3b577e25","unstructured":"yes","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/owner_key"]},
"group#3e4c708b65c5f6f9cba2c6361ece318133c6a9f3c096bbf61af4fc1ccae68386":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e4c708b65c5f6f9cba2c6361ece318133c6a9f3c096bbf61af4fc1ccae68386","unstructured":"yes","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/topic"]},
"group#faffa3e8a7a422d8e86b84f107da5fff8e2a90e1ca3cf2c53fbef95d1055ee4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"faffa3e8a7a422d8e86b84f107da5fff8e2a90e1ca3cf2c53fbef95d1055ee4f","unstructured":"yes","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/listener"]},
"group#592582eed26fe8265d51f8720dd465356344eda3c59ffe776cf720b9502d9850":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"592582eed26fe8265d51f8720dd465356344eda3c59ffe776cf720b9502d9850","unstructured":"yes","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/password_prefixes"]},
"group#4ab313dcdb06679bd5894fb47959769349cf1fdbe2fba83c41312ab484a72bd5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4ab313dcdb06679bd5894fb47959769349cf1fdbe2fba83c41312ab484a72bd5","unstructured":"yes","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/knowledge_paths"]},
"group#e2870c7eb40d9b6743295734e981b80520094bc337093a0cc17aefd7d12cedc5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2870c7eb40d9b6743295734e981b80520094bc337093a0cc17aefd7d12cedc5","unstructured":"no","targets":["method_input:list_knowledge#/methods/list_knowledge/args/properties/limit"]},
"group#82b24832827ebcf0e7ee6c6409eaed722ec2caadd390fb811292e9b6db4aadb5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82b24832827ebcf0e7ee6c6409eaed722ec2caadd390fb811292e9b6db4aadb5","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/knowledge"]},
"group#cdee04e0c37524b84ac9d321ee386d1996871f68c04743f384814961f08e8057":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdee04e0c37524b84ac9d321ee386d1996871f68c04743f384814961f08e8057","unstructured":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/episode_revision"]},
"group#851471a6490c4c01a91fecccb06e037b0b1761dc9ad0b2afbd1bad0995c79726":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"851471a6490c4c01a91fecccb06e037b0b1761dc9ad0b2afbd1bad0995c79726","unstructured":"yes","targets":["method_result:query_context#/methods/query_context/returns/$defs/ContextMatch/properties/episode"]},
"group#0f37285eb7dfc94867bcbc73963034c15c66c423e7a6af2a78ce28d3a1b10336":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0f37285eb7dfc94867bcbc73963034c15c66c423e7a6af2a78ce28d3a1b10336","unstructured":"no","targets":["method_result:query_context#/methods/query_context/returns/$defs/ContextMatch/properties/score"]},
"group#a2e1e611e041a9a042db58925a96e66dbf5b8a276573fb88740da6e8a848f1da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_1930","chunk_sha256":"b0d15aa37688f5e77d240cfc8751d9b60914a59df644b4e00d9c64e58601aa9a","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"a2e1e611e041a9a042db58925a96e66dbf5b8a276573fb88740da6e8a848f1da","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#d6f1e629eb735cdb7cf610afd704f7d39e53879bd76a92fec2804c406ccfa00c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"d6f1e629eb735cdb7cf610afd704f7d39e53879bd76a92fec2804c406ccfa00c","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#1628c6c08cbb563645dcfdb790d38b43985970f13598a721989440b4c636c768":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1628c6c08cbb563645dcfdb790d38b43985970f13598a721989440b4c636c768","unstructured":"yes","targets":["state#/fields/chat_model"]},
"group#3f224983fb45aa3d8657a723a831a2210746e86ff180d966fee383d675b95601":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f224983fb45aa3d8657a723a831a2210746e86ff180d966fee383d675b95601","unstructured":"unresolved","targets":["state#/fields/dedup_window_hrs"]},
"group#f64775e77c00e9f8870f53dd2d1fa1a1857ec76254abca4f5bd11ba36c9dd811":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f64775e77c00e9f8870f53dd2d1fa1a1857ec76254abca4f5bd11ba36c9dd811","unstructured":"no","targets":["state#/fields/dedup_window_hrs/field_type/json_schema"]},
"group#db108ade2b5345615e587dfd58e5d883c23492ba9912ff7c6c8063d300640959":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"db108ade2b5345615e587dfd58e5d883c23492ba9912ff7c6c8063d300640959","unstructured":"unresolved","targets":["state#/fields/embedding_plugin"]},
"group#f52617c5c61f5684cfc91bf1fec30bed9ead1debc58f83ad9f8b9e2fd6af0187":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f52617c5c61f5684cfc91bf1fec30bed9ead1debc58f83ad9f8b9e2fd6af0187","unstructured":"no","targets":["state#/fields/embedding_queue_depth"]},
"group#3cffa1348c7f5627e7e1b1190d9cf7d0dd25f4adb316515b0500f1fb82ad3f75":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3cffa1348c7f5627e7e1b1190d9cf7d0dd25f4adb316515b0500f1fb82ad3f75","unstructured":"no","targets":["state#/fields/episode_count"]},
"group#7c2a9c89ce693fdcbc0cde908c9beed0f415c3b251d8f85f30c21624147a3aa1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c2a9c89ce693fdcbc0cde908c9beed0f415c3b251d8f85f30c21624147a3aa1","unstructured":"no","targets":["state#/fields/episode_revision"]},
"group#e2986fc62efa5f201a871d1f2e9e4874fcf8a94bffd7bcdd70c78fba71be6103":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2986fc62efa5f201a871d1f2e9e4874fcf8a94bffd7bcdd70c78fba71be6103","unstructured":"yes","targets":["state#/fields/episodes"]},
"group#adb10d6b23784033989edfcf5bc7be5041cc7c3565dcf4a427cf5de5074eec28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"adb10d6b23784033989edfcf5bc7be5041cc7c3565dcf4a427cf5de5074eec28","unstructured":"yes","targets":["state#/fields/episodes/field_type/json_schema"]},
"group#57b954811bdc6a1f8b560c4a00e542bc3b354c963134114ea954a588a3e806a6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57b954811bdc6a1f8b560c4a00e542bc3b354c963134114ea954a588a3e806a6","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ExitReason","method_result:get_episode#/methods/get_episode/returns/$defs/ExitReason","method_result:list_episodes#/methods/list_episodes/returns/$defs/ExitReason","method_result:query_context#/methods/query_context/returns/$defs/ExitReason","signal:episode_committed#/signals/0/payload/$defs/ExitReason","state#/fields/episodes/field_type/json_schema/$defs/ExitReason"]},
"group#3513e564556c0bcd592ddd1e5a01d85870a9956e4031678c252c0b53a70ffec5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3513e564556c0bcd592ddd1e5a01d85870a9956e4031678c252c0b53a70ffec5","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/OutcomeClass","method_result:get_episode#/methods/get_episode/returns/$defs/OutcomeClass","method_result:list_episodes#/methods/list_episodes/returns/$defs/OutcomeClass","method_result:query_context#/methods/query_context/returns/$defs/OutcomeClass","signal:episode_committed#/signals/0/payload/$defs/OutcomeClass","state#/fields/episodes/field_type/json_schema/$defs/OutcomeClass"]},
"group#15a33fc1f17aa9f526a20919fe0263d0a7ec1a94d61af41b211a56b0935d63b7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"15a33fc1f17aa9f526a20919fe0263d0a7ec1a94d61af41b211a56b0935d63b7","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode"]},
"group#1fb63edd44fcf139407192a05fee2c24fdf2984e1d30b7a51c9414c5f9a09992":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fb63edd44fcf139407192a05fee2c24fdf2984e1d30b7a51c9414c5f9a09992","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/additionalProperties","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/additionalProperties","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/additionalProperties","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/additionalProperties","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/additionalProperties"]},
"group#b471d60346d9b7e641a18d0da034efbaaa3cc7a5ca27863fc11f4dd8ea1e67bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b471d60346d9b7e641a18d0da034efbaaa3cc7a5ca27863fc11f4dd8ea1e67bc","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/run/anyOf/0","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/run/anyOf/0","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/run/anyOf/0","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/run/anyOf/0","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/run/anyOf/0"]},
"group#ffbe7bc847e9481711323d7d40a9620a2719eeb88eef8a71cadbbcc3e06898e2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ffbe7bc847e9481711323d7d40a9620a2719eeb88eef8a71cadbbcc3e06898e2","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/run/anyOf/1","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/run/anyOf/1","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/run/anyOf/1","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/run/anyOf/1","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/run/anyOf/1"]},
"group#4337a109cfc6dd95e8de463bd5be75a07099a33473f31b762f5ad01429a8ce3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4337a109cfc6dd95e8de463bd5be75a07099a33473f31b762f5ad01429a8ce3d","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/ReasoningEpisode/properties/tools_consulted/items","method_result:get_episode#/methods/get_episode/returns/$defs/ReasoningEpisode/properties/tools_consulted/items","method_result:list_episodes#/methods/list_episodes/returns/$defs/ReasoningEpisode/properties/tools_consulted/items","method_result:query_context#/methods/query_context/returns/$defs/ReasoningEpisode/properties/tools_consulted/items","state#/fields/episodes/field_type/json_schema/$defs/ReasoningEpisode/properties/tools_consulted/items"]},
"group#457c9474f166e14961210cb48331c3b4c601c1917af4aae65faaf340284214db":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"457c9474f166e14961210cb48331c3b4c601c1917af4aae65faaf340284214db","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction","method_result:query_context#/methods/query_context/returns/$defs/RunAction","signal:episode_committed#/signals/0/payload/$defs/RunAction","state#/fields/episodes/field_type/json_schema/$defs/RunAction"]},
"group#3427b3e6e837d4d0404c83585bc21865a57a674b5c1dd954cdf64fb36694390e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3427b3e6e837d4d0404c83585bc21865a57a674b5c1dd954cdf64fb36694390e","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunAction/additionalProperties","method_result:get_episode#/methods/get_episode/returns/$defs/RunAction/additionalProperties","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunAction/additionalProperties","method_result:query_context#/methods/query_context/returns/$defs/RunAction/additionalProperties","signal:episode_committed#/signals/0/payload/$defs/RunAction/additionalProperties","state#/fields/episodes/field_type/json_schema/$defs/RunAction/additionalProperties"]},
"group#68f5df7cbd2f976e27edf289fe354ad658f3c96a49dd468713ec698d2266a9e5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"68f5df7cbd2f976e27edf289fe354ad658f3c96a49dd468713ec698d2266a9e5","unstructured":"unresolved","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord","method_result:query_context#/methods/query_context/returns/$defs/RunRecord","signal:episode_committed#/signals/0/payload/$defs/RunRecord","state#/fields/episodes/field_type/json_schema/$defs/RunRecord"]},
"group#46026f4cc0c87ca70a3d685b0ca23761f30fe1129fa208d85d3bf6f40c61cba4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46026f4cc0c87ca70a3d685b0ca23761f30fe1129fa208d85d3bf6f40c61cba4","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/additionalProperties","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/additionalProperties","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/additionalProperties","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/additionalProperties","signal:episode_committed#/signals/0/payload/$defs/RunRecord/additionalProperties","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/additionalProperties"]},
"group#774da478dced092e9221fbaf463e26ab9bacdaa25f56f4a480a346dc35e74745":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"774da478dced092e9221fbaf463e26ab9bacdaa25f56f4a480a346dc35e74745","unstructured":"unresolved","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunRecord/properties/actions/items","method_result:get_episode#/methods/get_episode/returns/$defs/RunRecord/properties/actions/items","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunRecord/properties/actions/items","method_result:query_context#/methods/query_context/returns/$defs/RunRecord/properties/actions/items","signal:episode_committed#/signals/0/payload/$defs/RunRecord/properties/actions/items","state#/fields/episodes/field_type/json_schema/$defs/RunRecord/properties/actions/items"]},
"group#156f9d638d05927b6efdd2a20a0fbfb82c0d4dc0660af574e353c2762c72076b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"156f9d638d05927b6efdd2a20a0fbfb82c0d4dc0660af574e353c2762c72076b","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/RunStatus","method_result:get_episode#/methods/get_episode/returns/$defs/RunStatus","method_result:list_episodes#/methods/list_episodes/returns/$defs/RunStatus","method_result:query_context#/methods/query_context/returns/$defs/RunStatus","signal:episode_committed#/signals/0/payload/$defs/RunStatus","state#/fields/episodes/field_type/json_schema/$defs/RunStatus"]},
"group#2606fc5aca729d60d1c3559aa285f6b7922ea9142fadf6abe84551dea3cbea9f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2606fc5aca729d60d1c3559aa285f6b7922ea9142fadf6abe84551dea3cbea9f","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/$defs/Trigger","method_result:get_episode#/methods/get_episode/returns/$defs/Trigger","method_result:list_episodes#/methods/list_episodes/returns/$defs/Trigger","method_result:query_context#/methods/query_context/returns/$defs/Trigger","signal:episode_committed#/signals/0/payload/$defs/Trigger","state#/fields/episodes/field_type/json_schema/$defs/Trigger"]},
"group#1a5f3b7b2e81c14ec5cbbbfb2f9756e11f496fe62e34a046c1554b6fe18c5d7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a5f3b7b2e81c14ec5cbbbfb2f9756e11f496fe62e34a046c1554b6fe18c5d7f","unstructured":"yes","targets":["state#/fields/episodes/field_type/json_schema/additionalProperties"]},
"group#52078224c3f9105952c23bb61137c8d8775d21316e9ae8a359e87e1ee1d41e0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"52078224c3f9105952c23bb61137c8d8775d21316e9ae8a359e87e1ee1d41e0c","unstructured":"no","targets":["state#/fields/episodes_truncated"]},
"group#7e92b2c52cced848f399c08ac1fc3f3452e0222e42e41780e1f7f6a798fac717":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7e92b2c52cced848f399c08ac1fc3f3452e0222e42e41780e1f7f6a798fac717","unstructured":"no","targets":["state#/fields/input_type"]},
"group#115bf031252e0a6d2ea3771616005eea856b18ad95a4990d03752db6f1a363cc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"115bf031252e0a6d2ea3771616005eea856b18ad95a4990d03752db6f1a363cc","unstructured":"no","targets":["state#/fields/input_type/field_type/json_schema"]},
"group#b4200f18b40573d0c533746b193cd33e0e8a96e33f3cb1173ff91e6a66d49e28":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b4200f18b40573d0c533746b193cd33e0e8a96e33f3cb1173ff91e6a66d49e28","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/InputType","method_result:get_config#/methods/get_config/returns/$defs/InputType","method_result:set_config#/methods/set_config/returns/$defs/InputType","state#/fields/input_type/field_type/json_schema/$defs/InputType"]},
"group#349bfa057d28efcc894a275b154cec4ecc62a0ee8edc1fe2878c0852aba3e963":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"349bfa057d28efcc894a275b154cec4ecc62a0ee8edc1fe2878c0852aba3e963","unstructured":"yes","targets":["state#/fields/knowledge"]},
"group#01e561a77d90fc1d7599a07d9e2e653b789310af8d01a5bcb6495e2fd5088789":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"01e561a77d90fc1d7599a07d9e2e653b789310af8d01a5bcb6495e2fd5088789","unstructured":"yes","targets":["state#/fields/knowledge/field_type/json_schema"]},
"group#b69c5924244069989d78f2e48878381f43eccc4f2c221a472f9ca5a3d5265344":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b69c5924244069989d78f2e48878381f43eccc4f2c221a472f9ca5a3d5265344","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush"]},
"group#d53ac9be128225d016e1165e3aa78ed4cdf2ca04ac0a1211bdbfd6bf4d65f6d2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d53ac9be128225d016e1165e3aa78ed4cdf2ca04ac0a1211bdbfd6bf4d65f6d2","unstructured":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/$defs/KnowledgePush/additionalProperties","state#/fields/knowledge/field_type/json_schema/$defs/KnowledgePush/additionalProperties"]},
"group#33d583ee27def0468a6f548efa724ae577a473d2fe46df77414b2d7b9f63cb09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33d583ee27def0468a6f548efa724ae577a473d2fe46df77414b2d7b9f63cb09","unstructured":"yes","targets":["state#/fields/knowledge/field_type/json_schema/additionalProperties"]},
"group#545ad0724976d48509e65c11eaffde75c7754f4fbd89e634a9394a1c3673575c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"545ad0724976d48509e65c11eaffde75c7754f4fbd89e634a9394a1c3673575c","unstructured":"no","targets":["state#/fields/knowledge_count"]},
"group#c558d2c63b033f904be560b9baf3f5499cae20e9a1baedca4f4d0ae0f4c39328":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c558d2c63b033f904be560b9baf3f5499cae20e9a1baedca4f4d0ae0f4c39328","unstructured":"no","targets":["state#/fields/knowledge_truncated"]},
"group#0782ef51cfb62f114bd778855c093b96b0f46c5d7b329a76de3fc9336d19b1ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0782ef51cfb62f114bd778855c093b96b0f46c5d7b329a76de3fc9336d19b1ed","unstructured":"yes","targets":["state#/fields/last_vectorized_at"]},
"group#6fb6b9976c37974ba6bd346ae7972a9b66a9fb5be5f80d4e9963598a03f1efb8":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6fb6b9976c37974ba6bd346ae7972a9b66a9fb5be5f80d4e9963598a03f1efb8","unstructured":"yes","targets":["state#/fields/llm_plugin"]},
"group#71ffba3548b38048383ee5fb2fb0839a59e2cebd1c2bb92a4ccea8a2d5af3450":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"71ffba3548b38048383ee5fb2fb0839a59e2cebd1c2bb92a4ccea8a2d5af3450","unstructured":"yes","targets":["state#/fields/nesting_policy"]},
"group#46ea731f35b38bb457fc2c4f199739af2694de2c7a61544fc9083fc72658d309":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46ea731f35b38bb457fc2c4f199739af2694de2c7a61544fc9083fc72658d309","unstructured":"unresolved","targets":["state#/fields/nesting_policy/field_type/json_schema"]},
"group#91c322ef64e51fffb805d0d5ee5f200b08596bea869a49993c0c9ebf3d28f650":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91c322ef64e51fffb805d0d5ee5f200b08596bea869a49993c0c9ebf3d28f650","unstructured":"yes","targets":["method_input:set_config#/methods/set_config/args/$defs/NestingPolicy","method_result:get_config#/methods/get_config/returns/$defs/NestingPolicy","method_result:set_config#/methods/set_config/returns/$defs/NestingPolicy","state#/fields/nesting_policy/field_type/json_schema/$defs/NestingPolicy"]},
"group#5bd8706f7d334002edadf458d7e6f9953a74ec73e7e1fe7f62f8e2b531d6fb93":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5bd8706f7d334002edadf458d7e6f9953a74ec73e7e1fe7f62f8e2b531d6fb93","unstructured":"no","targets":["state#/fields/output_dtype"]},
"group#abbf6a8db4e0445afc040386ceb8ce7345f93127f35424770fa715ef149ddde5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abbf6a8db4e0445afc040386ceb8ce7345f93127f35424770fa715ef149ddde5","unstructured":"no","targets":["state#/fields/output_dtype/field_type/json_schema"]},
"group#c3100c1ecf2d5fa4439970e63698f8c2f5047266b6054262e59a5659b2ca04c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c3100c1ecf2d5fa4439970e63698f8c2f5047266b6054262e59a5659b2ca04c6","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/OutputDtype","method_result:get_config#/methods/get_config/returns/$defs/OutputDtype","method_result:set_config#/methods/set_config/returns/$defs/OutputDtype","state#/fields/output_dtype/field_type/json_schema/$defs/OutputDtype"]},
"group#898703851c008e5743b142c4b9976d83dc90c494c1b1e0c443a8f1aeff3d127d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"898703851c008e5743b142c4b9976d83dc90c494c1b1e0c443a8f1aeff3d127d","unstructured":"unresolved","targets":["state#/fields/qdrant_collection"]},
"group#37dfc6b5be991aaf30a414891ab06479e662993886006db07a9980b2f6831260":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"37dfc6b5be991aaf30a414891ab06479e662993886006db07a9980b2f6831260","unstructured":"no","targets":["state#/fields/queue_alert_threshold"]},
"group#ec0af192b0daaff6323d51c028adaa495fa07832ff00b2e29d0fb0a016413bd1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec0af192b0daaff6323d51c028adaa495fa07832ff00b2e29d0fb0a016413bd1","unstructured":"no","targets":["state#/fields/queue_alert_threshold/field_type/json_schema"]},
"group#31ec2f53260c583ed5e6ee72bd3e48008c4ba7d5d84d33ad91416049fed95c06":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"31ec2f53260c583ed5e6ee72bd3e48008c4ba7d5d84d33ad91416049fed95c06","unstructured":"no","targets":["state#/fields/reasoning_active"]},
"group#066fdecb63e61d8abb3ba8dd90be630cc395265ba07aeba0c139ae87e11c8dae":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"066fdecb63e61d8abb3ba8dd90be630cc395265ba07aeba0c139ae87e11c8dae","unstructured":"no","targets":["state#/fields/running"]},
"group#e5ca1c478404e03a0e2ea6ea7141e8824ba5c4a9a15b336a8ee49e5c0cf30b97":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5ca1c478404e03a0e2ea6ea7141e8824ba5c4a9a15b336a8ee49e5c0cf30b97","unstructured":"unresolved","targets":["state#/fields/significance"]},
"group#8d5cc11e85e58c723d80fa0d538543c12e329b6885122ad84086ccfd7127ea04":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d5cc11e85e58c723d80fa0d538543c12e329b6885122ad84086ccfd7127ea04","unstructured":"no","targets":["state#/fields/significance/field_type/object/level"]},
"group#7bec70bc39f60be65c9b1d520f6d0d194f60918d1d186659aea6393950e9a947":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bec70bc39f60be65c9b1d520f6d0d194f60918d1d186659aea6393950e9a947","unstructured":"yes","targets":["state#/fields/significance/field_type/object/rule"]},
"group#b1f774f84b40670ebccdfb2b5f41495bc643b1ea8ca9162d35a3ca1c96fb03a2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b1f774f84b40670ebccdfb2b5f41495bc643b1ea8ca9162d35a3ca1c96fb03a2","unstructured":"no","targets":["state#/fields/vector_dims"]},
"group#673b98d66a24f866ed16542394fea08a4ef08d1a2e966f049f235204e12ecb28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"673b98d66a24f866ed16542394fea08a4ef08d1a2e966f049f235204e12ecb28","unstructured":"yes","targets":["state#/fields/vector_id"]},
"group#f9deec3c2b7e33aca80e3b357eb8b34d4eff4236eecca9bd230c50cff2caa7c8":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9deec3c2b7e33aca80e3b357eb8b34d4eff4236eecca9bd230c50cff2caa7c8","unstructured":"no","targets":["state#/fields/vectorization_enabled"]},
"group#0095b56916394565fcdc19f0acd35a0663daca0eee08b0e1240c5980073a80e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0095b56916394565fcdc19f0acd35a0663daca0eee08b0e1240c5980073a80e9","unstructured":"yes","targets":["method_input:Chat#/methods/Chat/args"]},
"group#a876afc626aa2b47edde8857975e83f2f57dad3c3c907e7f7e68e8cad407492a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a876afc626aa2b47edde8857975e83f2f57dad3c3c907e7f7e68e8cad407492a","unstructured":"unresolved","targets":["method_input:Chat#/methods/Chat/args/$defs/ChatMessage"]},
"group#e054c9193d425afaf8b46e0b90aac498d420f5504d7aa5ae55f7c916bab641be":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e054c9193d425afaf8b46e0b90aac498d420f5504d7aa5ae55f7c916bab641be","unstructured":"no","targets":["method_input:Chat#/methods/Chat/args/$defs/ChatMessage/additionalProperties"]},
"group#6893c8f30a7c8339379e64bbc13524799f688d0a48e19693785dc381d21208e0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6893c8f30a7c8339379e64bbc13524799f688d0a48e19693785dc381d21208e0","unstructured":"no","targets":["method_input:Chat#/methods/Chat/args/additionalProperties"]},
"group#30d8d1a85608e6835e232ca886cd28f772da944e91c570fbc0c6aef1967bab09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30d8d1a85608e6835e232ca886cd28f772da944e91c570fbc0c6aef1967bab09","unstructured":"yes","targets":["method_input:Chat#/methods/Chat/args/properties/conversation_id"]},
"group#8eabdc243f2f353c15c2bd0fb1967d77ec96c5a0c4c6ba52df5ca2b034a5a89f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"8eabdc243f2f353c15c2bd0fb1967d77ec96c5a0c4c6ba52df5ca2b034a5a89f","unstructured":"yes","targets":["method_input:Chat#/methods/Chat/args/properties/message"]},
"group#a5a59b72afa0a06a67709894f64cae0e8cf3a184ca08c613cfece891f37e6283":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5a59b72afa0a06a67709894f64cae0e8cf3a184ca08c613cfece891f37e6283","unstructured":"yes","targets":["method_input:Chat#/methods/Chat/args/properties/messages"]},
"group#d67a929f5d0c435848047ce81a818b1c93d719d525bfb4cc2b2d5fae062699a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d67a929f5d0c435848047ce81a818b1c93d719d525bfb4cc2b2d5fae062699a6","unstructured":"yes","targets":["method_input:Chat#/methods/Chat/args/properties/messages/items"]},
"group#1f4596ebea79bc3ba3d47bfa97adb9c7256fa6745b275e992c7e0a2b84d97fee":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1f4596ebea79bc3ba3d47bfa97adb9c7256fa6745b275e992c7e0a2b84d97fee","unstructured":"yes","targets":["method_input:Chat#/methods/Chat/args/properties/model"]},
"group#15b26412743a3b781b5fc651d4c0bd9620fb5b7655e88e2bbe41eac08301941b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15b26412743a3b781b5fc651d4c0bd9620fb5b7655e88e2bbe41eac08301941b","unstructured":"yes","targets":["method_input:Chat#/methods/Chat/args/properties/provider"]},
"group#af657edc56fb7bf5096f247f14d2a350a0268e213be0184194114620da15141b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af657edc56fb7bf5096f247f14d2a350a0268e213be0184194114620da15141b","unstructured":"yes","targets":["method_result:Chat#/methods/Chat/returns"]},
"group#b3cee85a0b44093a8d63b813a17b6dc615c2b40f300146891acab24107e61f0d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3cee85a0b44093a8d63b813a17b6dc615c2b40f300146891acab24107e61f0d","unstructured":"no","targets":["method_result:Chat#/methods/Chat/returns/additionalProperties"]},
"group#f2a588222e25de31a4115a2840ddc0cb38c14b85ea141e4d9aca9e4fb995d8a4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"f2a588222e25de31a4115a2840ddc0cb38c14b85ea141e4d9aca9e4fb995d8a4","unstructured":"yes","targets":["method_result:Chat#/methods/Chat/returns/properties/content"]},
"group#802b241d640f001b874c6daa50671fdd851e3b5b1f880ec236029b5e097493c7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"802b241d640f001b874c6daa50671fdd851e3b5b1f880ec236029b5e097493c7","unstructured":"yes","targets":["method_result:Chat#/methods/Chat/returns/properties/finish_reason"]},
"group#8e334e33c8207f52307f701b64d1a2011e9a554743ed7eb5da26183f56682145":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e334e33c8207f52307f701b64d1a2011e9a554743ed7eb5da26183f56682145","unstructured":"yes","targets":["method_result:Chat#/methods/Chat/returns/properties/model"]},
"group#31e1aa282222e4359478c5bcdc2fb9555b094fbdb80d357c8d697cb4ca4f8a7f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31e1aa282222e4359478c5bcdc2fb9555b094fbdb80d357c8d697cb4ca4f8a7f","unstructured":"yes","targets":["method_result:Chat#/methods/Chat/returns/properties/provider"]},
"group#67b67939eebd79b778d23560f7fdd4110a613caf11ffd9190321f460f88cb688":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67b67939eebd79b778d23560f7fdd4110a613caf11ffd9190321f460f88cb688","unstructured":"yes","targets":["method_result:Chat#/methods/Chat/returns/properties/usage"]},
"group#013b7bdfa90b9c31c1c68b3a401702b5619925c8de20c1677c6f39914d2f5107":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"013b7bdfa90b9c31c1c68b3a401702b5619925c8de20c1677c6f39914d2f5107","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args"]},
"group#820f4fd188c2ddb3764829b3a24a240ca09df2794a8c895a46b6dfd0b0725cf7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"820f4fd188c2ddb3764829b3a24a240ca09df2794a8c895a46b6dfd0b0725cf7","unstructured":"no","targets":["method_input:classify_significance#/methods/classify_significance/args/additionalProperties"]},
"group#0de9b005138db9930eb28dc6ade2e1136a1c92fa5fc3b30213a165fb0dc0cf2b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0de9b005138db9930eb28dc6ade2e1136a1c92fa5fc3b30213a165fb0dc0cf2b","unstructured":"yes","targets":["method_input:classify_significance#/methods/classify_significance/args/properties/episode"]},
"group#1b25915462c378a52f54b373dfe837ae848ac94a7275c3a613bed6046024e587":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b25915462c378a52f54b373dfe837ae848ac94a7275c3a613bed6046024e587","unstructured":"unresolved","targets":["method_result:classify_significance#/methods/classify_significance/returns"]},
"group#88885a4b6afd5b0e2b4f6171fc8df3f6fa8afc30aa4b0ef2faa299d2a2c81aae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88885a4b6afd5b0e2b4f6171fc8df3f6fa8afc30aa4b0ef2faa299d2a2c81aae","unstructured":"unresolved","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/Significance"]},
"group#a95553139792bbd6fa1ca69ba61deea61beaecf6b25054f893bef297c723ce38":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a95553139792bbd6fa1ca69ba61deea61beaecf6b25054f893bef297c723ce38","unstructured":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/Significance/additionalProperties"]},
"group#04e08f8658be896c4cd5b27511c8c99340af82f81ec4fa57074f777b2fbb3c6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04e08f8658be896c4cd5b27511c8c99340af82f81ec4fa57074f777b2fbb3c6e","unstructured":"yes","targets":["method_result:classify_significance#/methods/classify_significance/returns/$defs/SignificanceLevel"]},
"group#0b9950bfda58d77dfd664efde8b25bd23e5e9b96ee004bd80351466f9abea515":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b9950bfda58d77dfd664efde8b25bd23e5e9b96ee004bd80351466f9abea515","unstructured":"no","targets":["method_result:classify_significance#/methods/classify_significance/returns/additionalProperties"]},
"group#087ed0c3e59fa63a6825ffb2764b759bee20ec93f035afcb80b2d4601e4b29ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"087ed0c3e59fa63a6825ffb2764b759bee20ec93f035afcb80b2d4601e4b29ee","unstructured":"unresolved","targets":["method_result:classify_significance#/methods/classify_significance/returns/properties/significance"]},
"group#1cee49c51a4470d893593cfeaf11556babe77804e98531cf27478ac7ee3cc987":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cee49c51a4470d893593cfeaf11556babe77804e98531cf27478ac7ee3cc987","unstructured":"unresolved","targets":["method_input:get_config#/methods/get_config/args"]},
"group#39236886fefd0854bedafc80638e7eda3a5e15b612a872b7a3544b105a0c807e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39236886fefd0854bedafc80638e7eda3a5e15b612a872b7a3544b105a0c807e","unstructured":"no","targets":["method_input:get_config#/methods/get_config/args/additionalProperties"]},
"group#fde595495b262200a1e790a921d8322899368cb6e421e33776b88e237071675d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fde595495b262200a1e790a921d8322899368cb6e421e33776b88e237071675d","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#5a0513ceb8dbd80a0214a50aafb4f398238cf653ae72de03e682e9f8c3f77bd6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a0513ceb8dbd80a0214a50aafb4f398238cf653ae72de03e682e9f8c3f77bd6","unstructured":"yes","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig"]},
"group#d47d77e8b211808acb823432d0edcdafd3849736701a127b3a67d3f3b19040c7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d47d77e8b211808acb823432d0edcdafd3849736701a127b3a67d3f3b19040c7","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/CtlPlaneChatbotConfig/additionalProperties","method_result:get_config#/methods/get_config/returns/$defs/CtlPlaneChatbotConfig/additionalProperties","method_result:set_config#/methods/set_config/returns/$defs/CtlPlaneChatbotConfig/additionalProperties"]},
"group#529b9566d33563a7c614606d03be7e4ab4a49ae1e3a461ccbe22988169a7c7d2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"529b9566d33563a7c614606d03be7e4ab4a49ae1e3a461ccbe22988169a7c7d2","unstructured":"yes","targets":["method_input:set_config#/methods/set_config/args/$defs/MatryoshkaDim","method_result:get_config#/methods/get_config/returns/$defs/MatryoshkaDim","method_result:set_config#/methods/set_config/returns/$defs/MatryoshkaDim"]},
"group#c488dd0a373f470397cfc54db528846545b0225a57f441d16450d18db2196d51":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c488dd0a373f470397cfc54db528846545b0225a57f441d16450d18db2196d51","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/additionalProperties"]},
"group#d21e9fe5b84a26e8fa41bb7af017525d6b73b533419ac60573f830c924623a3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d21e9fe5b84a26e8fa41bb7af017525d6b73b533419ac60573f830c924623a3a","unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/0"]},
"group#cd30de53e5c9f65a44afc40506d18e8779524b94e34f8e9130927a5887163933":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd30de53e5c9f65a44afc40506d18e8779524b94e34f8e9130927a5887163933","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/1"]},
"group#44f247297d99d1daa52ecd800eb83f2c3fa691340119b81c26221566591fbe5b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44f247297d99d1daa52ecd800eb83f2c3fa691340119b81c26221566591fbe5b","unstructured":"unresolved","targets":["method_input:get_doorbell#/methods/get_doorbell/args"]},
"group#7136765c1b44a79460569edde1d01bd648e9410a719421391c73f1d23fa8f427":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"7136765c1b44a79460569edde1d01bd648e9410a719421391c73f1d23fa8f427","unstructured":"no","targets":["method_input:get_doorbell#/methods/get_doorbell/args/additionalProperties"]},
"group#12a54ac4a011ceaf204428302973d5e6afff44e2f86591846036d3d0e205838e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12a54ac4a011ceaf204428302973d5e6afff44e2f86591846036d3d0e205838e","unstructured":"unresolved","targets":["method_result:get_doorbell#/methods/get_doorbell/returns"]},
"group#785967661fddbabf6765d30feecac49ad3d24af9a892ada6068f9b2bf2e0b32f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"785967661fddbabf6765d30feecac49ad3d24af9a892ada6068f9b2bf2e0b32f","unstructured":"no","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/additionalProperties"]},
"group#81a80fdf481210bbd44569f3e6fb79493fa17d72486f00d93eee9624a306dc25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81a80fdf481210bbd44569f3e6fb79493fa17d72486f00d93eee9624a306dc25","unstructured":"yes","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/knowledge_paths/items"]},
"group#71cd4fdcf39d2943e179fdfa92590674b4a42404e30d40b0fcb592f22f068695":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71cd4fdcf39d2943e179fdfa92590674b4a42404e30d40b0fcb592f22f068695","unstructured":"yes","targets":["method_result:get_doorbell#/methods/get_doorbell/returns/properties/password_prefixes/items"]},
"group#cfe50f9d243b3170a51ded53654f8e1b03f4ad2de60b248c204a1f7c4a8b2df0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cfe50f9d243b3170a51ded53654f8e1b03f4ad2de60b248c204a1f7c4a8b2df0","unstructured":"yes","targets":["method_input:get_episode#/methods/get_episode/args"]},
"group#bd5fa9ba637e1e9d03769a447784eaeeee82ea48045f90085522421c2f0a3187":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd5fa9ba637e1e9d03769a447784eaeeee82ea48045f90085522421c2f0a3187","unstructured":"no","targets":["method_input:get_episode#/methods/get_episode/args/additionalProperties"]},
"group#640eb2842dfb27bbacc5e287f2968cc7b9659792217877866e5f5b1286f8171a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"640eb2842dfb27bbacc5e287f2968cc7b9659792217877866e5f5b1286f8171a","unstructured":"yes","targets":["method_input:get_episode#/methods/get_episode/args/properties/episode_id"]},
"group#f6ad67426c3e07e8c3ab4201f5d13b28447790c6e3c0f3ec582550f7394ccc6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f6ad67426c3e07e8c3ab4201f5d13b28447790c6e3c0f3ec582550f7394ccc6a","unstructured":"unresolved","targets":["method_result:get_episode#/methods/get_episode/returns"]},
"group#7e318b4ecf3d6524868803a48252ab07c4a9b68d22b4f7392f74e91393580efc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7e318b4ecf3d6524868803a48252ab07c4a9b68d22b4f7392f74e91393580efc","unstructured":"no","targets":["method_result:get_episode#/methods/get_episode/returns/additionalProperties"]},
"group#88727ae68b39ffb4bd8731cc3d4eee7420e576134849073c2d431a9c7fc60438":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88727ae68b39ffb4bd8731cc3d4eee7420e576134849073c2d431a9c7fc60438","unstructured":"unresolved","targets":["method_result:get_episode#/methods/get_episode/returns/properties/episode"]},
"group#2ff75310550b4e7007435d0fa37ebc8f8eae56d0a4470afb67931c868a7ba78f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ff75310550b4e7007435d0fa37ebc8f8eae56d0a4470afb67931c868a7ba78f","unstructured":"yes","targets":["method_result:get_episode#/methods/get_episode/returns/properties/episode/anyOf/0"]},
"group#f52fdad10528ec728b929014ed246e49b62fd954ed987dfe5e1ad8ff65e5aed8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f52fdad10528ec728b929014ed246e49b62fd954ed987dfe5e1ad8ff65e5aed8","unstructured":"no","targets":["method_result:get_episode#/methods/get_episode/returns/properties/episode/anyOf/1"]},
"group#65a9ca81cbf1701b9f92bb114354bf681c818c72b8284bb8d048e46795401c4c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65a9ca81cbf1701b9f92bb114354bf681c818c72b8284bb8d048e46795401c4c","unstructured":"no","targets":["method_input:list_episodes#/methods/list_episodes/args"]},
"group#b9c1d946b0fb4f66d4279ac67d950210753b99834c3096c54bc4f09f54db8243":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9c1d946b0fb4f66d4279ac67d950210753b99834c3096c54bc4f09f54db8243","unstructured":"no","targets":["method_input:list_episodes#/methods/list_episodes/args/additionalProperties"]},
"group#3c8627db7a982facbe4e33aa3d9ba14ebfefe842ede3e1451cc785bddf5bae9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"3c8627db7a982facbe4e33aa3d9ba14ebfefe842ede3e1451cc785bddf5bae9d","unstructured":"yes","targets":["method_input:list_episodes#/methods/list_episodes/args/properties/after_episode_id"]},
"group#d1927e230cef26ec0f15a835944b3b259c9fef09acef65455cd53c70f8da0bdc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1927e230cef26ec0f15a835944b3b259c9fef09acef65455cd53c70f8da0bdc","unstructured":"no","targets":["method_input:list_episodes#/methods/list_episodes/args/properties/limit"]},
"group#0846175d3ee7aba8a6b8d8f1c5f6d8623642990913501d62a1249dfb7a3c6189":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0846175d3ee7aba8a6b8d8f1c5f6d8623642990913501d62a1249dfb7a3c6189","unstructured":"yes","targets":["method_result:list_episodes#/methods/list_episodes/returns"]},
"group#13fbb29dab9b1fcd8bf04e3ab15aff14f9fe515f70f2961a2a895b6cd3128c10":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13fbb29dab9b1fcd8bf04e3ab15aff14f9fe515f70f2961a2a895b6cd3128c10","unstructured":"no","targets":["method_result:list_episodes#/methods/list_episodes/returns/additionalProperties"]},
"group#abd58e982813bc95bc2673bbf7eb6340482f72a006a73ff942aa3b4e8638272f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"abd58e982813bc95bc2673bbf7eb6340482f72a006a73ff942aa3b4e8638272f","unstructured":"no","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episode_count"]},
"group#91987644ba7c3265cbb11b7eddbee70c26e8721e29903e4da966706316150920":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91987644ba7c3265cbb11b7eddbee70c26e8721e29903e4da966706316150920","unstructured":"no","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episode_revision"]},
"group#2e13b76fe6932fd09a6480d67117ee4397ea96197c8fc0136db6b18cb1eb60c6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2e13b76fe6932fd09a6480d67117ee4397ea96197c8fc0136db6b18cb1eb60c6","unstructured":"yes","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episodes"]},
"group#74d2c5d2d2f31ed224197749054f84ccd87abd993b5a037cbb78e5156c4ed4c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74d2c5d2d2f31ed224197749054f84ccd87abd993b5a037cbb78e5156c4ed4c5","unstructured":"yes","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episodes/items"]},
"group#4ea33cd8de2a0ad03fead198a5ee1ba8931252b661d0d511e0d4e18d0e8fd168":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ea33cd8de2a0ad03fead198a5ee1ba8931252b661d0d511e0d4e18d0e8fd168","unstructured":"no","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/episodes_truncated"]},
"group#e690df9925b087cbd7aec83df2a459b4e017b578f1b9028c1e240cdaa49b7ef7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"e690df9925b087cbd7aec83df2a459b4e017b578f1b9028c1e240cdaa49b7ef7","unstructured":"yes","targets":["method_result:list_episodes#/methods/list_episodes/returns/properties/next_episode_id"]},
"group#98ec154adf9c0f3ad9a9110266d6252750942d519eb0d71e0025944fe497b41c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"98ec154adf9c0f3ad9a9110266d6252750942d519eb0d71e0025944fe497b41c","unstructured":"unresolved","targets":["method_input:list_knowledge#/methods/list_knowledge/args"]},
"group#c035442bd94abee20cf496ace7d241d366bcc89ea27a871a648540eb356aea7c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c035442bd94abee20cf496ace7d241d366bcc89ea27a871a648540eb356aea7c","unstructured":"no","targets":["method_input:list_knowledge#/methods/list_knowledge/args/additionalProperties"]},
"group#3e9f590c4d685f11e0e5307b95156baf001cae0d1a0b0cf4737c851163c33b58":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3e9f590c4d685f11e0e5307b95156baf001cae0d1a0b0cf4737c851163c33b58","unstructured":"unresolved","targets":["method_result:list_knowledge#/methods/list_knowledge/returns"]},
"group#f2ebed02ce5ecf18ed04f4348d4fbcc0dca1bd1ac0cd66be8f621d0f0141070f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2ebed02ce5ecf18ed04f4348d4fbcc0dca1bd1ac0cd66be8f621d0f0141070f","unstructured":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/additionalProperties"]},
"group#e0d5f1686c3a520019f791b994f76513221bd51eff3fce39b0cc9f165ffda753":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0d5f1686c3a520019f791b994f76513221bd51eff3fce39b0cc9f165ffda753","unstructured":"yes","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/knowledge/items"]},
"group#b45171c0fb263ebfdac57b404000c1775e320a51cd7c0f475073da22fbbb9921":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b45171c0fb263ebfdac57b404000c1775e320a51cd7c0f475073da22fbbb9921","unstructured":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/knowledge_count"]},
"group#1de9a4ce54e2b86cc0c87cd89cbce3867a70598835d42605ee130feaecfbbd8b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1de9a4ce54e2b86cc0c87cd89cbce3867a70598835d42605ee130feaecfbbd8b","unstructured":"no","targets":["method_result:list_knowledge#/methods/list_knowledge/returns/properties/knowledge_truncated"]},
"group#11807395d1aae5c00ae7b34396f4f2a3f3ca5b250d84b60b808b540682a43031":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"11807395d1aae5c00ae7b34396f4f2a3f3ca5b250d84b60b808b540682a43031","unstructured":"unresolved","targets":["method_input:query_context#/methods/query_context/args"]},
"group#3591c49541b0e836008c3c6d06a46210b719768d3d042a9a5f06c2c2c2e53904":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3591c49541b0e836008c3c6d06a46210b719768d3d042a9a5f06c2c2c2e53904","unstructured":"no","targets":["method_input:query_context#/methods/query_context/args/additionalProperties"]},
"group#5b317db2f5103d802946cadec07c40b8e194fe222ca279a1eea380d95564fdd5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5b317db2f5103d802946cadec07c40b8e194fe222ca279a1eea380d95564fdd5","unstructured":"yes","targets":["method_input:query_context#/methods/query_context/args/properties/after_episode_id"]},
"group#d44a1ad2ec606c236592e2261649bc7829c005721f8d37339ee0f4d674bf34ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d44a1ad2ec606c236592e2261649bc7829c005721f8d37339ee0f4d674bf34ce","unstructured":"no","targets":["method_input:query_context#/methods/query_context/args/properties/limit"]},
"group#13765c14563d1e14ee5dcb21593138d89cb25bb33d4dee366bbddcfc06c348aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13765c14563d1e14ee5dcb21593138d89cb25bb33d4dee366bbddcfc06c348aa","unstructured":"yes","targets":["method_input:query_context#/methods/query_context/args/properties/query"]},
"group#df64ecda19b8f3dce6ed6c9c6d643c7b7f0943ca46e8aab7ee5488a3f6223397":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df64ecda19b8f3dce6ed6c9c6d643c7b7f0943ca46e8aab7ee5488a3f6223397","unstructured":"no","targets":["method_input:query_context#/methods/query_context/args/properties/scan_limit"]},
"group#6847a6fc655cca2572256ea0988ad85ce3b715b045c3b469f5f72da4d20d0c11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6847a6fc655cca2572256ea0988ad85ce3b715b045c3b469f5f72da4d20d0c11","unstructured":"unresolved","targets":["method_result:query_context#/methods/query_context/returns"]},
"group#58fc47d83f34c5f36261b824e85764db25c2b7c449369047ea59bca2fc5fd9ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"58fc47d83f34c5f36261b824e85764db25c2b7c449369047ea59bca2fc5fd9ea","unstructured":"unresolved","targets":["method_result:query_context#/methods/query_context/returns/$defs/ContextMatch"]},
"group#b624e512b40a9afe3af01e4ebade339b81008121721b37d0684cb4900eb04d3e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b624e512b40a9afe3af01e4ebade339b81008121721b37d0684cb4900eb04d3e","unstructured":"no","targets":["method_result:query_context#/methods/query_context/returns/$defs/ContextMatch/additionalProperties"]},
"group#1472783afe242c0ce826b6d0fdf22727be79ce76840c376761f163d7d6dd189e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1472783afe242c0ce826b6d0fdf22727be79ce76840c376761f163d7d6dd189e","unstructured":"no","targets":["method_result:query_context#/methods/query_context/returns/additionalProperties"]},
"group#2e29741e66cbacb57b454174c58bfe6687b4a0c1f02e34289199d1a016d49015":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2e29741e66cbacb57b454174c58bfe6687b4a0c1f02e34289199d1a016d49015","unstructured":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/incompatible_embeddings"]},
"group#072f7a1851ba68e16a3307fac6686e1e8f11d8a618e98071682162a2c153df70":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"072f7a1851ba68e16a3307fac6686e1e8f11d8a618e98071682162a2c153df70","unstructured":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/indexed_episodes"]},
"group#3e8af8bacd2aa7b467aca00a192113db7a7a67468f1d0b2bbfb480be099d7a90":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e8af8bacd2aa7b467aca00a192113db7a7a67468f1d0b2bbfb480be099d7a90","unstructured":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/more_episodes"]},
"group#cb19bdc4238bf7baf3e9dadc044319f19227ee5e062a72f850f6418c049cc611":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb19bdc4238bf7baf3e9dadc044319f19227ee5e062a72f850f6418c049cc611","unstructured":"yes","targets":["method_result:query_context#/methods/query_context/returns/properties/next_episode_id"]},
"group#f67fe4fe112d92e5fb86749b6af57682ffbd97f352787653237a06ac9a6f0138":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f67fe4fe112d92e5fb86749b6af57682ffbd97f352787653237a06ac9a6f0138","unstructured":"yes","targets":["method_result:query_context#/methods/query_context/returns/properties/results"]},
"group#1b8aa73df61d1ad42c4ee8f8a97c456bc0f6604f8d27381812f5abdcc86a9f06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b8aa73df61d1ad42c4ee8f8a97c456bc0f6604f8d27381812f5abdcc86a9f06","unstructured":"yes","targets":["method_result:query_context#/methods/query_context/returns/properties/results/items"]},
"group#6befe6c7605901d7bd423b9fa53442efec40d9e661650a7c5c7d38b9497b38b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6befe6c7605901d7bd423b9fa53442efec40d9e661650a7c5c7d38b9497b38b3","unstructured":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/scanned_episodes"]},
"group#3ab0d7db7fe2531e78b9ddaf5544d9b1c2a333da4f6a5e99df93c929d424fae5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3ab0d7db7fe2531e78b9ddaf5544d9b1c2a333da4f6a5e99df93c929d424fae5","unstructured":"no","targets":["method_result:query_context#/methods/query_context/returns/properties/unvectorized_episodes"]},
"group#d1f41e7adf742ac1a7371f498673cfa371398142b739203c71e5c47e7587e102":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1f41e7adf742ac1a7371f498673cfa371398142b739203c71e5c47e7587e102","unstructured":"unresolved","targets":["method_input:set_config#/methods/set_config/args"]},
"group#ab3329c3a5031ddcb191b841c5faba4ea4acbd376437b9cd11dde342f18dee85":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab3329c3a5031ddcb191b841c5faba4ea4acbd376437b9cd11dde342f18dee85","unstructured":"no","targets":["method_input:set_config#/methods/set_config/args/additionalProperties"]},
"group#4a78e5ecff50eb55d9d31ba3d0e4178b9a631450dede10ded28fc46bb6092235":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4a78e5ecff50eb55d9d31ba3d0e4178b9a631450dede10ded28fc46bb6092235","unstructured":"unresolved","targets":["method_input:set_config#/methods/set_config/args/properties/config"]},
"group#82f82e21b117c88b5aa935586d9c330ff9864d3d8440d22e5ef20aa9669adf91":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82f82e21b117c88b5aa935586d9c330ff9864d3d8440d22e5ef20aa9669adf91","unstructured":"yes","targets":["method_result:set_config#/methods/set_config/returns"]},
"group#ca683be7ddfcb33bbe6091fe6db6185e38776b04f4a0c4441d77ecbdbe6ba8bd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca683be7ddfcb33bbe6091fe6db6185e38776b04f4a0c4441d77ecbdbe6ba8bd","unstructured":"yes","targets":["method_result:set_config#/methods/set_config/returns/$defs/ConfigPublication"]},
"group#755901cd12ce7b452db453047e06dce6b99b20f98cec78f62381aee53c77087e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"755901cd12ce7b452db453047e06dce6b99b20f98cec78f62381aee53c77087e","unstructured":"no","targets":["method_result:set_config#/methods/set_config/returns/additionalProperties"]},
"group#6d8810f4c176cf7adc807c7689d62b4d84c92853f182e94c21b5895ca78cb45f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6d8810f4c176cf7adc807c7689d62b4d84c92853f182e94c21b5895ca78cb45f","unstructured":"yes","targets":["method_result:set_config#/methods/set_config/returns/properties/config"]},
"group#fd061e4e3da0bd813fbfb77a0efded59fb08ced9a737b11f8e9d62f93e43a093":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd061e4e3da0bd813fbfb77a0efded59fb08ced9a737b11f8e9d62f93e43a093","unstructured":"yes","targets":["method_result:set_config#/methods/set_config/returns/properties/diagnostic"]},
"group#b6520daf3567cfa3eda2e3f0509e927189433429c473bd8fc629d60aeee7abdb":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_18","chunk_sha256":"85e62c9a520f5a8f4408ea01ad65e0511ceb3e03f70757c461e4fa98fbc2b9a6","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"b6520daf3567cfa3eda2e3f0509e927189433429c473bd8fc629d60aeee7abdb","unstructured":"yes","targets":["method_result:set_config#/methods/set_config/returns/properties/publication"]},
"group#7f800c550eddd90ebc65a178af4cb6a79e0b35e103a6d7fc51ca532bf4cfb5ac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f800c550eddd90ebc65a178af4cb6a79e0b35e103a6d7fc51ca532bf4cfb5ac","unstructured":"no","targets":["method_result:set_config#/methods/set_config/returns/properties/revision"]},
"group#ca2a9e12b61f5e5ddfb2c413c822f9576841e9d58b1aa55fbc6fc6f05ec27e6c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca2a9e12b61f5e5ddfb2c413c822f9576841e9d58b1aa55fbc6fc6f05ec27e6c","unstructured":"unresolved","targets":["method_input:vectorize#/methods/vectorize/args"]},
"group#1755b8c27d4aff36d3d6e90004a36a2d746787eb3a5e23b2ecb0642d51ed6324":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1755b8c27d4aff36d3d6e90004a36a2d746787eb3a5e23b2ecb0642d51ed6324","unstructured":"no","targets":["method_input:vectorize#/methods/vectorize/args/additionalProperties"]},
"group#d540e36d20af4960d4c6609f106eea3c2c3f13500dc8ce4802a7afae8179aa15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d540e36d20af4960d4c6609f106eea3c2c3f13500dc8ce4802a7afae8179aa15","unstructured":"yes","targets":["method_input:vectorize#/methods/vectorize/args/properties/episode_id"]},
"group#b216427b6b1fb8e05eaa30f637a30ea19ae304d349c05ca51a891b1d5839644c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b216427b6b1fb8e05eaa30f637a30ea19ae304d349c05ca51a891b1d5839644c","unstructured":"yes","targets":["method_result:vectorize#/methods/vectorize/returns"]},
"group#2602ed997faf0c69839b6f8c82ffe5bb55317a6cc8c01a0cf0cd257740dcf151":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2602ed997faf0c69839b6f8c82ffe5bb55317a6cc8c01a0cf0cd257740dcf151","unstructured":"yes","targets":["method_result:vectorize#/methods/vectorize/returns/$defs/EmbeddingProvider"]},
"group#8fd2ec4ec5427f3e1c0014b2a061e2bd0d37a3608bb9a16d3261246da92112b8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fd2ec4ec5427f3e1c0014b2a061e2bd0d37a3608bb9a16d3261246da92112b8","unstructured":"no","targets":["method_result:vectorize#/methods/vectorize/returns/additionalProperties"]},
"group#ae7d601405542bd3e6ab6b5b7303f93ef78d8914cf16947b614bba3ddad3567e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ae7d601405542bd3e6ab6b5b7303f93ef78d8914cf16947b614bba3ddad3567e","unstructured":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/config_revision"]},
"group#4f96c03e0d6a120ec7c2158c03e1de1644b500b33f5953182fb0dccbd83532b8":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_16","chunk_sha256":"87f1cb943e4777ec3eae8c92177282f88164c7a8ba7b833922ed075bb13efb28","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"4f96c03e0d6a120ec7c2158c03e1de1644b500b33f5953182fb0dccbd83532b8","unstructured":"yes","targets":["method_result:vectorize#/methods/vectorize/returns/properties/content_hash"]},
"group#6feee374d335b4700a31a2c7ded4e7e865bbf70f70bbe980baa28d1615a8745c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6feee374d335b4700a31a2c7ded4e7e865bbf70f70bbe980baa28d1615a8745c","unstructured":"no","targets":["method_result:vectorize#/methods/vectorize/returns/properties/dimensions"]},
"group#fd69edb0b4c64758a9ab83b88c1c35f33e347ea6427226897470c8cff019fe00":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_5","chunk_sha256":"f5475036676c43e0513e903433a9796f37baafe328dcc7982e6d912bac3f6e63","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"fd69edb0b4c64758a9ab83b88c1c35f33e347ea6427226897470c8cff019fe00","unstructured":"yes","targets":["method_result:vectorize#/methods/vectorize/returns/properties/episode_id"]},
"group#e77cb009a89583d4585197e24552503b68b020da652d58ec0da83ae862019bd2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e77cb009a89583d4585197e24552503b68b020da652d58ec0da83ae862019bd2","unstructured":"yes","targets":["method_result:vectorize#/methods/vectorize/returns/properties/model"]},
"group#726fc1732d52bdfb155ae27f5de191abcde0090df75a84a1cb9a59230f9de70f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"726fc1732d52bdfb155ae27f5de191abcde0090df75a84a1cb9a59230f9de70f","unstructured":"unresolved","targets":["method_result:vectorize#/methods/vectorize/returns/properties/provider"]},
"group#bd8278ea143641ec658da6d209221c74f50bd70d8c1b14108427d5fba5d90292":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd8278ea143641ec658da6d209221c74f50bd70d8c1b14108427d5fba5d90292","unstructured":"yes","targets":["method_result:vectorize#/methods/vectorize/returns/properties/provider_model"]},
"group#792e1fde115848509af8318185b817d6adfda7a34e16de3b6d88614b77d28196":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"792e1fde115848509af8318185b817d6adfda7a34e16de3b6d88614b77d28196","unstructured":"yes","targets":["method_result:vectorize#/methods/vectorize/returns/properties/vector"]},
"group#b5de7e40462819d983012b4089e6ef25dbc066fa9e03a325f48c5099014a4d0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5de7e40462819d983012b4089e6ef25dbc066fa9e03a325f48c5099014a4d0e","unstructured":"unresolved","targets":["method_result:vectorize#/methods/vectorize/returns/properties/vector/items"]},
"group#e9a2b878cf101b713a43a451e2259bcfea3688175a4b46ed55f8568cf4365471":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e9a2b878cf101b713a43a451e2259bcfea3688175a4b46ed55f8568cf4365471","unstructured":"unresolved","targets":["signal:episode_committed#/signals/0/payload"]},
"group#040d5d2b8c81b314c9c284760bfd32a82d420c63411649c802f55695b0013ee4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"040d5d2b8c81b314c9c284760bfd32a82d420c63411649c802f55695b0013ee4","unstructured":"no","targets":["signal:episode_committed#/signals/0/payload/additionalProperties"]},
"group#c0f1c02a18f26d3c96412fc4d04e9c39524be5d75863a1ccdfeb357a4a2d862e":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_34","chunk_sha256":"a675f989e20ea1b11c9405ea72712c5628896d8625a065179d6f44150bdc2ed7","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"c0f1c02a18f26d3c96412fc4d04e9c39524be5d75863a1ccdfeb357a4a2d862e","unstructured":"no","targets":["signal:episode_committed#/signals/0/payload/properties/confidence"]},
"group#750537e19ddd99220bd037e2b6d044db76a53ba61eba82a4a55c42e443aed987":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_934","chunk_sha256":"cb1510dd3e4a6c2511016468cf852ae8ea66e3be6ecf6f719a09be9b483b0b30","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"750537e19ddd99220bd037e2b6d044db76a53ba61eba82a4a55c42e443aed987","unstructured":"unresolved","targets":["signal:episode_committed#/signals/0/payload/properties/content_hash"]},
"group#cdaa8b423938a6a47c73eedfec239c4cbb535aa5c88b453d0fdc54f64f03d18d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdaa8b423938a6a47c73eedfec239c4cbb535aa5c88b453d0fdc54f64f03d18d","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/conversation_id"]},
"group#ed93fbb2c9d4d348fa779249015024dd4293ddbf8c94569d96e706b737b2ede1":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_459","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ed93fbb2c9d4d348fa779249015024dd4293ddbf8c94569d96e706b737b2ede1","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/decision_output"]},
"group#8d5b77f503c720fa494e110d43124d1389759b432713802fd597ebf2e3f02d5e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d5b77f503c720fa494e110d43124d1389759b432713802fd597ebf2e3f02d5e","unstructured":"no","targets":["signal:episode_committed#/signals/0/payload/properties/duration_ms"]},
"group#68f2a9968e25e2af497096dbbbd54088531c83cbd3cab8c0e14db29096e04400":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"68f2a9968e25e2af497096dbbbd54088531c83cbd3cab8c0e14db29096e04400","unstructured":"unresolved","targets":["signal:episode_committed#/signals/0/payload/properties/ended_at"]},
"group#5461cfb94df63d262fdc060817631afb84569ea4b1c3f343f9e2ef2bab9470f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5461cfb94df63d262fdc060817631afb84569ea4b1c3f343f9e2ef2bab9470f2","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/episode_id"]},
"group#bf9080b232df37432446943ed5f3dce1e9030f4891e231228bcad163e2f5c196":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf9080b232df37432446943ed5f3dce1e9030f4891e231228bcad163e2f5c196","unstructured":"no","targets":["signal:episode_committed#/signals/0/payload/properties/exit_reason"]},
"group#b829563377d8f943a54ce540a26711899aee8addd956476d83683b17edc2dfb5":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_810","chunk_sha256":"6ef444ffa388428dcb00878ce3c9e02c8dcccca7908ab72652787fb3e8572c09","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"b829563377d8f943a54ce540a26711899aee8addd956476d83683b17edc2dfb5","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/goal_text"]},
"group#aff93aaeb2c2a664406648814a97b98613a8618413edf31af6af4802367ea445":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"aff93aaeb2c2a664406648814a97b98613a8618413edf31af6af4802367ea445","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/on_behalf_of"]},
"group#d290ee277169eade86b32be414329f37dc7acfdee43a2c835328de5491196783":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d290ee277169eade86b32be414329f37dc7acfdee43a2c835328de5491196783","unstructured":"no","targets":["signal:episode_committed#/signals/0/payload/properties/outcome_class"]},
"group#a2e70b26fa9a55ce799f390abfdb7ebc370a0b9942a6148abaea0eec9e56bfc9":{"direct_pii":"no","domain":"privacy_compliance","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2017","chunk_sha256":"f42524da49ef10f5510b3c83e01a5c48a450c3bffde799c592369b8bed311390","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a2e70b26fa9a55ce799f390abfdb7ebc370a0b9942a6148abaea0eec9e56bfc9","unstructured":"no","targets":["signal:episode_committed#/signals/0/payload/properties/pii_flagged"]},
"group#e0b23cc08a158f83300e1644d17d0fd7bd4a734ed209bf433dd2a2ee33b7dbd1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0b23cc08a158f83300e1644d17d0fd7bd4a734ed209bf433dd2a2ee33b7dbd1","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/plugin_id"]},
"group#4c407ccb0aa092d2de933d9a447f144036294b0ade999755873114a1cad01d69":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4c407ccb0aa092d2de933d9a447f144036294b0ade999755873114a1cad01d69","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/principal_id"]},
"group#bbce243b3db3b436a5c039b3548c610b9061178e3599c1b9895d7e81235e1a93":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_e0d058bb9840d4b4c6e4b1a4_structured-v2_352","chunk_sha256":"a16c90ce910e55b60a1a623dbd98070e7f2176208bb0f41a2da4d52a4464721b","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e0d058bb9840d4b4c6e4b1a4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"bbce243b3db3b436a5c039b3548c610b9061178e3599c1b9895d7e81235e1a93","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/reasoning_summary"]},
"group#fa5a6ec3af2164e202e6765a6b66beabab927ff7298a7e93d443a7b45685668d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa5a6ec3af2164e202e6765a6b66beabab927ff7298a7e93d443a7b45685668d","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/run"]},
"group#4b988439397334d7b3d1fb44283e7f910e9e4ab3b66f73d2c362007c84bf239c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b988439397334d7b3d1fb44283e7f910e9e4ab3b66f73d2c362007c84bf239c","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/run/anyOf/0"]},
"group#368d95878c0278ba736330deee352f550c6626aa9da78aef7f65c1227055f0d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"368d95878c0278ba736330deee352f550c6626aa9da78aef7f65c1227055f0d4","unstructured":"no","targets":["signal:episode_committed#/signals/0/payload/properties/run/anyOf/1"]},
"group#eac5b6f05364c9991779b2f5ddce3848f0cefb0e2ce095f2da618b0467745d4b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eac5b6f05364c9991779b2f5ddce3848f0cefb0e2ce095f2da618b0467745d4b","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/session_genesis"]},
"group#5378d371b5a5acd4a577671a115ac03a162d0a37b6b268ece7d31c835f6afa39":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5378d371b5a5acd4a577671a115ac03a162d0a37b6b268ece7d31c835f6afa39","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/session_id"]},
"group#a1c31dbb0df686bf265356837031ac100c0b360c26bf1432c1ad4ab964848854":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a1c31dbb0df686bf265356837031ac100c0b360c26bf1432c1ad4ab964848854","unstructured":"unresolved","targets":["signal:episode_committed#/signals/0/payload/properties/started_at"]},
"group#6f5d41bb2403dd6c990811bfb7187a192d16e352f20f8f7ae954193cf033e9bf":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f5d41bb2403dd6c990811bfb7187a192d16e352f20f8f7ae954193cf033e9bf","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/tools_consulted"]},
"group#ab21ac52a7a9b60bff765b6c7522e3df56796a8d2e08c997d9663f6b36a787db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab21ac52a7a9b60bff765b6c7522e3df56796a8d2e08c997d9663f6b36a787db","unstructured":"yes","targets":["signal:episode_committed#/signals/0/payload/properties/tools_consulted/items"]},
"group#eaf9c871243e18f26b151c686f89db80493c920f3c10ecf7b6a32fafe2c319dc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eaf9c871243e18f26b151c686f89db80493c920f3c10ecf7b6a32fafe2c319dc","unstructured":"unresolved","targets":["signal:episode_committed#/signals/0/payload/properties/trigger"]},
"group#29ef71b736d40094f4955251a101522941b4cb282a07c5caa7d7af1ad82b04fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"29ef71b736d40094f4955251a101522941b4cb282a07c5caa7d7af1ad82b04fd","unstructured":"yes","targets":["signal:knowledge_committed#/signals/1/payload"]},
"group#5527e2d24cd28b963acea862d5e8f3c63c4e3ad871ecc7751c010c7a161c86e6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5527e2d24cd28b963acea862d5e8f3c63c4e3ad871ecc7751c010c7a161c86e6","unstructured":"no","targets":["signal:knowledge_committed#/signals/1/payload/additionalProperties"]},
"group#be4dcc8b9c31e386c7a8905546427352c0082e5bd687327ee293914474a58523":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"be4dcc8b9c31e386c7a8905546427352c0082e5bd687327ee293914474a58523","unstructured":"yes","targets":["signal:knowledge_committed#/signals/1/payload/properties/content"]},
"group#d954c5b3c6791bdad8253d62da2382e8b96eb9c99de839825937f02e64bd91ed":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"d954c5b3c6791bdad8253d62da2382e8b96eb9c99de839825937f02e64bd91ed","unstructured":"unresolved","targets":["signal:knowledge_committed#/signals/1/payload/properties/content_hash"]},
"group#3be0aac6fcc222121f8905e74dc07615138a8fb880233b1a359ff9fb850845c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"3be0aac6fcc222121f8905e74dc07615138a8fb880233b1a359ff9fb850845c2","unstructured":"unresolved","targets":["signal:knowledge_committed#/signals/1/payload/properties/created_at"]},
"group#140748774a29d3579fd0f7104cb7f858d582131be60335aa041584882c9f1ead":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_47f8704e370d838fbc634288_structured-v2_402","chunk_sha256":"d681ff9d4c93ecc9c2e046afd55b94bcc2583b8d72a07357bb15fcf3fd9ae57f","source_sha256":"b8ff7f2b7f8232bbd42b14a4fbbe4dddc12ce81d556efcd76d19dd89519499b3","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_47f8704e370d838fbc634288"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"140748774a29d3579fd0f7104cb7f858d582131be60335aa041584882c9f1ead","unstructured":"unresolved","targets":["signal:knowledge_committed#/signals/1/payload/properties/principal_id"]},
"group#4c6163f22209ef6056437b7fd334157d96536a978a5ba5963558a4d61b33d94b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4c6163f22209ef6056437b7fd334157d96536a978a5ba5963558a4d61b33d94b","unstructured":"unresolved","targets":["signal:knowledge_committed#/signals/1/payload/properties/push_id"]},
"group#201b2a3276d7190d915c9f0664e0f1be0d6480954c0c9c782e2331fc2a32e83b":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_2324dcbdd207d8691b53ccdd_structured-v3_3","chunk_sha256":"560f76c80a6324bab789c7b7f5cebdfadac23f22919dba6c3cfa8d1b2bc93df5","source_sha256":"1fa4e220078ba2f7330ae433fd3de5e82fc8957b4d2360b0532801c6d8531a2a","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/demos/pdf-to-catalog/comparison/README.md","version_id":"ver_2324dcbdd207d8691b53ccdd"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"201b2a3276d7190d915c9f0664e0f1be0d6480954c0c9c782e2331fc2a32e83b","unstructured":"no","targets":["signal:knowledge_committed#/signals/1/payload/properties/relevance_score"]},
"group#3126734c4c7c180482d3bff45584782866440a5dd2726005675c6c799a4c9c6c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3126734c4c7c180482d3bff45584782866440a5dd2726005675c6c799a4c9c6c","unstructured":"yes","targets":["signal:knowledge_committed#/signals/1/payload/properties/session_genesis"]},
"group#6c6579812eb66420c4727ee03458c6d0a2ad2052b2b74a6cb1cd74e520e94f59":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6c6579812eb66420c4727ee03458c6d0a2ad2052b2b74a6cb1cd74e520e94f59","unstructured":"yes","targets":["signal:knowledge_committed#/signals/1/payload/properties/session_id"]},
"group#4d9fa8e42c8434d228bb32e5c397ae972634ee5dc5d53608c2c28646f7098af2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d9fa8e42c8434d228bb32e5c397ae972634ee5dc5d53608c2c28646f7098af2","unstructured":"yes","targets":["signal:knowledge_committed#/signals/1/payload/properties/source_id"]},
"group#d14313f7ba4c49ffa5846c597ccbc67d996a9f2f2ac4bb2ea3ee79b6afceb44b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"d14313f7ba4c49ffa5846c597ccbc67d996a9f2f2ac4bb2ea3ee79b6afceb44b","unstructured":"yes","targets":["signal:knowledge_committed#/signals/1/payload/properties/suggested_action"]},
"group#74f4b073917791775ef44049525f9c5d5bd29a4253bdb004b172b9285ee4826f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74f4b073917791775ef44049525f9c5d5bd29a4253bdb004b172b9285ee4826f","unstructured":"yes","targets":["signal:knowledge_committed#/signals/1/payload/properties/trigger"]},
"group#0279e8f67544b946b7e5ad80de5f8a5f27e790fd7b0def6352407d638231c960":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0279e8f67544b946b7e5ad80de5f8a5f27e790fd7b0def6352407d638231c960","unstructured":"yes","targets":["signal:knowledge_committed#/signals/1/payload/properties/trigger_reason"]}
}"####,
    }
}
// End source-owned Jev field context.
