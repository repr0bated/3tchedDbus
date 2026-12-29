//! Session activity informs suggestions; it never grants a right to search.
//! Only the verified caller's current Search result can supply a suggestion.

use dashmap::DashMap;
use op_plugins::state_plugins::cognitive::{SearchOutput, SearchSource, SearchSourceState};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::Instant;
use tokio::sync::RwLock;

/// Maximum activity window to keep per session
const ACTIVITY_WINDOW_SIZE: usize = 50;
/// Minimum time between proactive pushes to same session
const MIN_PUSH_INTERVAL_SECS: u64 = 30;
/// Idle threshold for context refresh (seconds)
const IDLE_REFRESH_THRESHOLD_SECS: u64 = 300; // 5 minutes
/// Minimum relevance score to push knowledge
const MIN_RELEVANCE_SCORE: f32 = 0.75;

/// Types of knowledge push triggers
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushTrigger {
    /// User started working on a new topic/domain
    NewTopicDetected,
    /// Session seems stuck (repeated similar queries/errors)
    StuckSession,
    /// Query appears incomplete or missing context
    ContextGap,
    /// Usage pattern suggests specific resource need
    PatternMatch,
    /// Session milestone reached (e.g., 10th query)
    SessionMilestone,
    /// User returned after idle period
    IdleRecovery,
    /// Tool usage suggests knowledge gap
    ToolGuidance,
    /// Error pattern detected
    ErrorAssistance,
}

impl std::fmt::Display for PushTrigger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PushTrigger::NewTopicDetected => write!(f, "new_topic_detected"),
            PushTrigger::StuckSession => write!(f, "stuck_session"),
            PushTrigger::ContextGap => write!(f, "context_gap"),
            PushTrigger::PatternMatch => write!(f, "pattern_match"),
            PushTrigger::SessionMilestone => write!(f, "session_milestone"),
            PushTrigger::IdleRecovery => write!(f, "idle_recovery"),
            PushTrigger::ToolGuidance => write!(f, "tool_guidance"),
            PushTrigger::ErrorAssistance => write!(f, "error_assistance"),
        }
    }
}

/// A proactive knowledge push notification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgePush {
    /// Unique push ID
    pub id: String,
    /// Session ID this push is for
    pub session_id: String,
    /// What triggered this push
    pub trigger: PushTrigger,
    /// Human-readable trigger description
    pub trigger_reason: String,
    /// Relevance score (0.0 - 1.0)
    pub relevance_score: f32,
    /// Timestamp
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Pushed knowledge content
    pub content: KnowledgeContent,
    /// Suggested action for user
    pub suggested_action: Option<String>,
    /// Whether this was automatically pushed or on-demand
    pub proactive: bool,
}

/// Content types for knowledge pushes
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KnowledgeContent {
    /// Memory entries from the knowledge base
    MemoryEntries {
        namespace: String,
        entries: Vec<serde_json::Value>,
        context: String,
    },
    /// RAG search results
    RagResults {
        query: String,
        results: Vec<serde_json::Value>,
        sources: Vec<String>,
    },
    /// Session context summary
    ContextSummary {
        session_overview: String,
        related_namespaces: Vec<String>,
        suggested_next_steps: Vec<String>,
    },
    /// Tool usage guidance
    ToolGuidance {
        tool_name: String,
        usage_tips: Vec<String>,
        example_usage: serde_json::Value,
    },
    /// Error resolution guidance
    ErrorAssistance {
        error_pattern: String,
        resolution_steps: Vec<String>,
        related_docs: Vec<String>,
    },
}

/// Tracked activity within a session
#[derive(Debug, Clone)]
pub struct SessionActivity {
    pub timestamp: Instant,
    pub activity_type: ActivityType,
    pub content: String,
    pub metadata: serde_json::Value,
}

/// Types of session activity
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityType {
    ToolCall,
    Query,
    ContextSwitch,
    Error,
    Idle,
    ReturnFromIdle,
    // ─── coding signals ───
    /// A source file was opened/viewed in the workspace.
    FileOpened,
    /// An edit was applied to a source file.
    EditApplied,
    /// A build/compile error occurred (counts as an error signal).
    BuildError,
    /// A test failed (counts as an error signal).
    TestFailure,
    /// A diff/changeset was viewed.
    DiffViewed,
    /// Navigation to a symbol (definition/reference).
    SymbolNavigated,
}

impl ActivityType {
    /// Whether this activity should increment the recent-error counter used by
    /// stuck/error-assistance detection. Build errors and test failures are
    /// first-class error signals for coding sessions.
    pub fn is_error_signal(self) -> bool {
        matches!(
            self,
            ActivityType::Error | ActivityType::BuildError | ActivityType::TestFailure
        )
    }

    /// Parse a wire string into an `ActivityType`. Unknown values fall back to
    /// `Query` so callers never reject a request on a typo. Shared by the HTTP
    /// `/context/record` handler and the `code_context` MCP tool.
    pub fn parse(s: &str) -> Self {
        match s {
            "tool_call" => ActivityType::ToolCall,
            "query" => ActivityType::Query,
            "context_switch" => ActivityType::ContextSwitch,
            "error" => ActivityType::Error,
            "idle" => ActivityType::Idle,
            "return_from_idle" => ActivityType::ReturnFromIdle,
            "file_opened" => ActivityType::FileOpened,
            "edit_applied" => ActivityType::EditApplied,
            "build_error" => ActivityType::BuildError,
            "test_failure" => ActivityType::TestFailure,
            "diff_viewed" => ActivityType::DiffViewed,
            "symbol_navigated" => ActivityType::SymbolNavigated,
            _ => ActivityType::Query,
        }
    }
}

/// Per-session context state
#[derive(Debug)]
struct SessionContextState {
    session_id: String,
    /// Sliding window of recent activity
    activity_window: VecDeque<SessionActivity>,
    /// Last proactive push timestamp
    last_push: Option<Instant>,
    /// Last activity timestamp (for idle detection)
    last_activity: Instant,
    /// Current topic/domain being worked on
    current_topics: Vec<String>,
    /// Error count in recent window
    recent_error_count: u32,
    /// Query similarity tracking (for stuck detection)
    query_hashes: VecDeque<u64>,
    /// Push suppression flags
    suppressed_triggers: Vec<PushTrigger>,
    last_search: Option<(String, SearchSource, u64)>,
    recent_pushes: VecDeque<Instant>,
}

impl SessionContextState {
    fn new(session_id: String) -> Self {
        Self {
            session_id,
            activity_window: VecDeque::with_capacity(ACTIVITY_WINDOW_SIZE),
            last_push: None,
            last_activity: Instant::now(),
            current_topics: Vec::new(),
            recent_error_count: 0,
            query_hashes: VecDeque::with_capacity(10),
            suppressed_triggers: Vec::new(),
            last_search: None,
            recent_pushes: VecDeque::new(),
        }
    }

    fn record_activity(
        &mut self,
        activity_type: ActivityType,
        content: String,
        metadata: serde_json::Value,
    ) {
        self.last_activity = Instant::now();

        if activity_type.is_error_signal() {
            self.recent_error_count += 1;
        }

        // Use only the admitted operation names for live topics. Arguments
        // and results never become topic labels.
        if let (Some(plugin), Some(method)) = (
            metadata.get("plugin").and_then(serde_json::Value::as_str),
            metadata.get("method").and_then(serde_json::Value::as_str),
        ) {
            let topic = format!("{plugin}.{method}");
            self.current_topics.retain(|previous| previous != &topic);
            self.current_topics.insert(0, topic);
            self.current_topics.truncate(5);
        }

        if activity_type == ActivityType::Query {
            self.query_hashes.push_back(Self::compute_hash(&content));
            while self.query_hashes.len() > 10 {
                self.query_hashes.pop_front();
            }
        }
        let activity = SessionActivity {
            timestamp: Instant::now(),
            activity_type,
            content,
            metadata,
        };

        self.activity_window.push_back(activity);

        // Keep window size bounded
        while self.activity_window.len() > ACTIVITY_WINDOW_SIZE {
            if let Some(removed) = self.activity_window.pop_front()
                && removed.activity_type.is_error_signal()
            {
                self.recent_error_count = self.recent_error_count.saturating_sub(1);
            }
        }

    }

    fn compute_hash(content: &str) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        content.hash(&mut hasher);
        hasher.finish()
    }

    fn is_idle(&self) -> bool {
        self.last_activity.elapsed().as_secs() > IDLE_REFRESH_THRESHOLD_SECS
    }

    fn can_push(&self) -> bool {
        if let Some(last) = self.last_push {
            last.elapsed().as_secs() >= MIN_PUSH_INTERVAL_SECS
        } else {
            true
        }
    }

    fn record_push(&mut self) {
        let now = Instant::now();
        self.last_push = Some(now);
        self.recent_pushes.push_back(now);
    }

    /// Detect if session appears stuck (similar repeated queries)
    fn is_stuck(&self) -> bool {
        if self.query_hashes.len() < 3 {
            return false;
        }

        // Check for repeated similar queries (simplified: exact hash match)
        let recent: Vec<_> = self.query_hashes.iter().rev().take(3).collect();
        recent.windows(2).any(|w| w[0] == w[1])
    }

    fn suppress_trigger(&mut self, trigger: PushTrigger) {
        if !self.suppressed_triggers.contains(&trigger) {
            self.suppressed_triggers.push(trigger);
        }
    }

    fn is_suppressed(&self, trigger: PushTrigger) -> bool {
        self.suppressed_triggers.contains(&trigger)
    }
}

/// Context awareness engine configuration
#[derive(Debug, Clone)]
pub struct ContextAwarenessConfig {
    /// Enable proactive pushing
    pub proactive_enabled: bool,
    /// Enable pattern detection
    pub pattern_detection_enabled: bool,
    /// Minimum relevance threshold
    pub min_relevance_score: f32,
    /// Push rate limit (seconds between pushes)
    pub push_rate_limit_secs: u64,
    /// Idle threshold for context refresh
    pub idle_threshold_secs: u64,
    /// Maximum pushes per session per hour
    pub max_pushes_per_hour: u32,
}

impl Default for ContextAwarenessConfig {
    fn default() -> Self {
        Self {
            proactive_enabled: true,
            pattern_detection_enabled: true,
            min_relevance_score: MIN_RELEVANCE_SCORE,
            push_rate_limit_secs: MIN_PUSH_INTERVAL_SECS,
            idle_threshold_secs: IDLE_REFRESH_THRESHOLD_SECS,
            max_pushes_per_hour: 20,
        }
    }
}

/// Context awareness engine with proactive knowledge pushing
pub struct ContextAwarenessEngine {
    config: ContextAwarenessConfig,
    /// Session context states
    session_states: DashMap<String, RwLock<SessionContextState>>,
}

impl ContextAwarenessEngine {
    pub fn new(config: ContextAwarenessConfig) -> Self {
        Self { config, session_states: Default::default() }
    }

    /// Record activity for context tracking
    pub async fn record_activity(
        &self,
        session_id: &str,
        activity_type: ActivityType,
        content: String,
        metadata: serde_json::Value,
    ) {
        // Get or create session state
        let state = self
            .session_states
            .entry(session_id.to_string())
            .or_insert_with(|| RwLock::new(SessionContextState::new(session_id.to_string())));

        // Record in session state
        state.write().await.record_activity(activity_type, content, metadata);
    }

    /// Snapshot the awareness signals for a session (async, never blocks).
    ///
    /// Returns `None` if the session has no recorded activity. Used by the
    /// `code_context` tool to report stuck/error/topic state alongside results.
    pub async fn get_session_signals(&self, session_id: &str) -> Option<serde_json::Value> {
        let entry = self.session_states.get(session_id)?;
        let state = entry.read().await;
        Some(serde_json::json!({
            "session_id": state.session_id,
            "activity_count": state.activity_window.len(),
            "recent_error_count": state.recent_error_count,
            "is_stuck": state.is_stuck(),
            "is_idle": state.is_idle(),
            "current_topics": state.current_topics,
        }))
    }

    /// The bridge checks consent, caller, turn, source and completed receipt.
    /// Return only an index into that result; neither query nor text is
    /// retained here or broadcast to other subscribers.
    pub async fn suggestion(
        &self, session_id: &str, partition: &str, query: &str,
        source: SearchSource, result: &SearchOutput,
    ) -> Option<u8> {
        if !self.config.proactive_enabled || query.trim().is_empty() || result.search_id.is_empty()
            || !result.looked_in.iter().any(|r| r.source == source && r.state == SearchSourceState::Answered)
        {
            return None;
        }
        let index = result.hits.iter().position(|hit| {
            hit.source == source && !hit.place.is_empty() && !hit.text.trim().is_empty()
                && hit.score.is_finite() && hit.score >= self.config.min_relevance_score
        }).and_then(|index| u8::try_from(index).ok())?;
        let session = self.session_states.entry(session_id.to_owned())
            .or_insert_with(|| RwLock::new(SessionContextState::new(session_id.to_owned())));
        let mut state = session.write().await;
        let hash = SessionContextState::compute_hash(query.trim());
        let prior = state.last_search.replace((partition.to_owned(), source, hash));
        let same_partition = prior.as_ref().is_some_and(|(key, _, _)| key == partition);
        let trigger = if !same_partition {
            PushTrigger::NewTopicDetected
        } else if state.recent_error_count >= 3 {
            PushTrigger::ErrorAssistance
        } else if state.last_activity.elapsed().as_secs() > self.config.idle_threshold_secs {
            PushTrigger::IdleRecovery
        } else if self.config.pattern_detection_enabled
            && (state.is_stuck() || prior.as_ref().is_some_and(|(_, _, last)| *last == hash))
        {
            PushTrigger::StuckSession
        } else if prior.is_some_and(|(_, old, _)| old != source) {
            PushTrigger::NewTopicDetected
        } else {
            return None;
        };
        state.recent_pushes.retain(|instant| instant.elapsed().as_secs() < 3_600);
        if !state.can_push() || state.is_suppressed(trigger)
            || state.last_push.is_some_and(|last| last.elapsed().as_secs() < self.config.push_rate_limit_secs)
            || state.recent_pushes.len() >= self.config.max_pushes_per_hour as usize
        {
            return None;
        }
        state.record_push();
        state.suppress_trigger(trigger);
        Some(index)
    }

    /// Get session context statistics
    pub async fn get_session_stats(&self, session_id: &str) -> Option<serde_json::Value> {
        self.session_states.get(session_id).map(|state| {
            let state = state.blocking_read();
            serde_json::json!({
                "session_id": state.session_id,
                "activity_count": state.activity_window.len(),
                "recent_error_count": state.recent_error_count,
                "is_idle": state.is_idle(),
                "can_push": state.can_push(),
                "current_topics": state.current_topics,
                "suppressed_triggers": state.suppressed_triggers.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
            })
        })
    }

    /// Clear suppressed triggers for a session (e.g., after explicit user action)
    pub async fn reset_suppressions(&self, session_id: &str) {
        if let Some(state) = self.session_states.get(session_id) {
            let mut state = state.write().await;
            state.suppressed_triggers.clear();
        }
    }

    /// Get count of active tracked sessions
    pub fn get_active_session_count(&self) -> usize {
        self.session_states
            .iter()
            .filter(|entry| !entry.value().try_read().is_ok_and(|state| state.is_idle()))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_detect_stuck_session() {
        let mut state = SessionContextState::new("test".to_string());

        // Add similar queries
        for _i in 0..5 {
            state.record_activity(
                ActivityType::Query,
                "how to fix error".to_string(),
                serde_json::json!({}),
            );
        }

        assert!(state.is_stuck());
    }

    #[test]
    fn should_not_detect_stuck_with_varied_queries() {
        let mut state = SessionContextState::new("test".to_string());

        state.record_activity(
            ActivityType::Query,
            "how to fix database error".to_string(),
            serde_json::json!({}),
        );
        state.record_activity(
            ActivityType::Query,
            "how to configure api endpoint".to_string(),
            serde_json::json!({}),
        );
        state.record_activity(
            ActivityType::Query,
            "how to deploy application".to_string(),
            serde_json::json!({}),
        );

        assert!(!state.is_stuck());
    }

    #[test]
    fn should_track_error_count() {
        let mut state = SessionContextState::new("test".to_string());

        state.record_activity(
            ActivityType::Error,
            "error 1".to_string(),
            serde_json::json!({}),
        );
        state.record_activity(
            ActivityType::Error,
            "error 2".to_string(),
            serde_json::json!({}),
        );
        state.record_activity(
            ActivityType::Query,
            "query".to_string(),
            serde_json::json!({}),
        );

        assert_eq!(state.recent_error_count, 2);
    }

    #[test]
    fn should_respect_push_rate_limit() {
        let mut state = SessionContextState::new("test".to_string());

        assert!(state.can_push()); // First push allowed

        state.record_push();
        assert!(!state.can_push()); // Too soon
    }

    #[tokio::test]
    async fn suggestions_only_name_returned_hits_of_the_selected_source() {
        use op_plugins::state_plugins::cognitive::{SearchHit, SearchedSource};

        let engine = ContextAwarenessEngine::new(ContextAwarenessConfig::default());
        let source = SearchSource::Knowledge;
        let mut result = SearchOutput {
            search_id: "r1".into(),
            hits: Vec::new(),
            looked_in: vec![SearchedSource { source, state: SearchSourceState::Answered }],
        };
        assert!(engine.suggestion("session", "scope", "EMQX", source, &result).await.is_none());
        result.hits.push(SearchHit {
            source, place: "doc".into(), text: "EMQX guide".into(), score: 0.9,
            links: Vec::new(), evidence: None,
        });
        let request = |source| engine.suggestion("session", "scope", "EMQX", source, &result);
        assert!(request(SearchSource::Conversations).await.is_none());
        assert_eq!(request(source).await, Some(0));
        assert!(request(source).await.is_none());
    }
}
