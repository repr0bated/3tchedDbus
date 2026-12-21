//! `chat_sdk`: the Chat SDK as an identity-run binary (`chat-sdk`, built in the
//! Kiroween repository's `sdk/`).
//!
//! As with threetched, the binary reports its commands (`--surface`), generated
//! at its build from the Chat SDK's own TypeScript declarations. `opblob
//! seal-shm` captures them; each command is a method. The bridge runs a command
//! inside the caller's own container, which is the identity.
//!
//! `Turn` is the bridge's own method: one chat turn through the ZeroClaw
//! gateway's `/ws/chat` (`op-grpc-bridge` `gateway_chat`).

use op_state_store::{MethodDecl, SideEffect};

use super::project::ChatMode;
use super::sdk_cli::{CaptureSlot, Commands, SdkCliKind, SdkCliPlugin};

pub const PLUGIN_NAME: &str = "chat_sdk";

/// One user message to the caller's own ZeroClaw agent.
pub const TURN_METHOD: &str = "Turn";
pub const TURN_CAPABILITY: &str = "cap.software.chat-sdk.turn@v1";
pub const TURN_SUBID: &str = "obs.service.chat-sdk.turn@v1";

/// Remove the caller's retained conversation for this chat.
pub const CLEAR_MEMORY_METHOD: &str = "ClearMemory";
pub const CLEAR_MEMORY_SUBID: &str = "obs.service.chat-sdk.clear-memory@v1";

/// A turn's default and longest run time, in seconds (six hours).
pub const TURN_SECONDS_DEFAULT: u32 = 15 * 60;
pub const TURN_SECONDS_MIN: u32 = 60;
pub const TURN_SECONDS_MAX: u32 = 6 * 60 * 60;

fn turn_seconds_default() -> u32 {
    TURN_SECONDS_DEFAULT
}

/// `Turn` input. Only the new message is sent; the turn's ZeroClaw session
/// holds the conversation.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnInput {
    /// The chat's id, a hyphenated UUID. With the caller's identity it selects
    /// the chat's ZeroClaw session.
    #[schemars(length(min = 36, max = 36))]
    pub chat_id: String,
    /// The selected chat mode. With the caller's identity it selects the agent.
    pub mode: ChatMode,
    /// The new user message.
    #[schemars(length(min = 1, max = 65536))]
    pub message: String,
    /// Semantic search for this turn: Qdrant vector search and the Voyage
    /// embeddings it needs. Off, the turn's calls to those methods
    /// (`semantic_search_method`) are refused.
    #[serde(default)]
    pub semantic_search: bool,
    // Only explicit false in UI Render opts out. Keep the sealed wire schema stable.
    /// Keep the chat's memory: the turn talks to the chat's own ZeroClaw
    /// session, which holds every earlier turn sent with this on. Off, the
    /// turn starts with no memory, in a session of its own that is removed
    /// when the turn ends.
    #[serde(default)]
    pub keep_memory: bool,
    /// The longest this turn may run, in seconds: 60 to 21600 (six hours).
    #[serde(default = "turn_seconds_default")]
    #[schemars(range(min = 60, max = 21600))]
    pub max_seconds: u32,
}

/// `ClearMemory` input.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClearMemoryInput {
    /// The chat's id, a hyphenated UUID.
    #[schemars(length(min = 36, max = 36))]
    pub chat_id: String,
}

/// `ClearMemory` output.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClearMemoryOutput {
    /// `true`: the chat's kept memory was removed. `false`: the chat kept no
    /// memory, so there was nothing to remove.
    pub cleared: bool,
}

/// The sealed methods that search vectors in Qdrant or embed text with
/// Voyage. A turn reaches them only with `semantic_search` on.
pub fn semantic_search_method(plugin: &str, method: &str) -> bool {
    matches!(
        (plugin, method),
        (
            "cognitive",
            "memory_semantic_query" | "code_search" | "code_context" | "code_index"
        ) | ("snowball", "search_own_events")
            | ("qdrant", "search_points")
            | ("embedding_model", "embed")
    )
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TurnStatus {
    Complete,
    Aborted,
    Refused,
    Error,
}

/// `Turn` output, the turn's receipt result.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TurnOutput {
    /// `complete`: the answer. `aborted`: the answer so far. `error` or
    /// `refused`: a fixed, user-safe reason.
    pub text: String,
    /// The model that answered; empty when none did.
    pub model: String,
    /// The provider profile that answered; empty when none did.
    pub provider: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Tool calls the agent made in this turn.
    pub tool_calls: u32,
    pub status: TurnStatus,
    /// The turn's canvas, a json-render spec of chat canvas components that
    /// the bridge builds from the calls the tracker ran for this turn. A
    /// canvas the model drew is part of it only when the turn made a tracked
    /// call. Absent when the turn made no tracked call and drew nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<serde_json::Value>,
    /// The tracked calls the turn made, in the order they completed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tracked: Vec<TrackedCall>,
}

/// One call the tracker ran for a turn (a child operation of the turn).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrackedCall {
    /// The call's operation id.
    pub operation_id: String,
    /// `plugin.method`.
    pub tool: String,
    /// The receipt's outcome.
    pub outcome: String,
    /// The receipt's terminal ledger event hash.
    pub event_hash: String,
}

static KIND: SdkCliKind = SdkCliKind {
    plugin_name: PLUGIN_NAME,
    env_var: "CHAT_SDK_BIN",
    installed: "/usr/local/libexec/op-dbus/sdk/chat-sdk",
    commands: Commands::Discovered,
    subsidiary: true,
    bridge_methods,
};

/// The turn's effect is provider egress through ZeroClaw. The sealed side
/// effects are only read and mutation, so it is `Read` like the binary's own
/// commands: it changes no plugin state, and its receipt is its record.
fn bridge_methods() -> Vec<MethodDecl> {
    vec![
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            TurnInput,
            TurnOutput,
        >(
            TURN_METHOD,
            SideEffect::Read,
            false,
            TURN_CAPABILITY,
            TURN_SUBID,
        ),
        // Whoever may chat may clear the memory of their own chat. Like the
        // turn, its effect is outside plugin state (it removes the chat's
        // ZeroClaw session), so it is `Read` and its receipt is its record. A
        // second clear of the same chat finds nothing and changes nothing.
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ClearMemoryInput,
            ClearMemoryOutput,
        >(
            CLEAR_MEMORY_METHOD,
            SideEffect::Read,
            true,
            TURN_CAPABILITY,
            CLEAR_MEMORY_SUBID,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn thread_memory_follows_mode_independently_of_semantic_search() {
        let input: TurnInput = serde_json::from_value(json!({
            "chat_id": "3f0c2b8e-4a51-4a8e-9d55-0f1e2d3c4b5a",
            "mode": "project",
            "message": "hi",
        }))
        .unwrap();
        assert!(!input.semantic_search);
        assert!(input.mode.keeps_thread(Some(false)));
        assert!(ChatMode::Personal.keeps_thread(Some(false)));
        assert!(ChatMode::UiRender.keeps_thread(None));
        assert!(ChatMode::UiRender.keeps_thread(Some(true)));
        assert!(!ChatMode::UiRender.keeps_thread(Some(false)));
        assert_eq!(input.max_seconds, TURN_SECONDS_DEFAULT);
    }

    #[test]
    fn semantic_methods_are_the_vector_and_embedding_calls() {
        assert!(semantic_search_method("cognitive", "memory_semantic_query"));
        assert!(semantic_search_method("snowball", "search_own_events"));
        assert!(semantic_search_method("embedding_model", "embed"));
        assert!(!semantic_search_method("cognitive", "memory_recall"));
        assert!(!semantic_search_method("snowball", "list_own_events"));
    }
}

static CAPTURED: CaptureSlot = CaptureSlot::new();

pub fn prepare_schema_capture() -> std::result::Result<(), super::sdk_cli::PrepareError> {
    CAPTURED.prepare(&KIND)
}

/// Build-script only. Does not run the binary and does not read the live catalog.
pub fn prepare_build_contract() {
    CAPTURED.prepare_build_contract(&KIND);
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| {
        std::sync::Arc::new(SdkCliPlugin {
            kind: &KIND,
            captured: &CAPTURED,
        })
    })
}
