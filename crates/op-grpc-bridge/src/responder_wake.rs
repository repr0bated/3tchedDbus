//! Retired. A browser turn is `chat_sdk.Turn` on the identity mount.
//! Nothing here dials a responder socket.

use serde::{Deserialize, Serialize};

/// A responder wake notification: tells the designated responder that a
/// request awaits their response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ResponderWake {
    /// The request ID the responder should claim.
    pub request_id: String,
    /// Owner key of the requester (for routing the response back).
    pub owner_key: String,
    /// Principal ID of the requester (for response scope).
    pub owner_principal_id: String,
    /// Conversation ID (for chat turns).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
}

/// Retired. Callers must not queue a turn on the lungs chat-responder socket.
pub(crate) async fn publish_responder_wake(
    _wake: ResponderWake,
    _responder_principal_id: &str,
) -> anyhow::Result<()> {
    anyhow::bail!("chat responder wake is retired; a turn is chat_sdk.Turn on the identity mount")
}

/// Build a ResponderWake for a chat turn.
pub(crate) fn chat_turn_wake(
    turn: &crate::chat_response_turns::PendingTurn,
    _message_preview: Option<&str>,
) -> ResponderWake {
    ResponderWake {
        request_id: turn.turn_id().to_string(),
        owner_key: {
            use sha2::{Digest, Sha256};
            format!("{:x}", Sha256::digest(turn.owner.principal_id.as_bytes()))
        },
        owner_principal_id: turn.owner.principal_id.clone(),
        conversation_id: Some(turn.conversation_id().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responder_wake_serializes() {
        let wake = ResponderWake {
            request_id: "turn-123".into(),
            owner_key: "ab".repeat(32),
            owner_principal_id: "human-principal".into(),
            conversation_id: Some("conv-456".into()),
        };
        let json = serde_json::to_string(&wake).unwrap();
        assert!(json.contains("turn-123"));
        assert!(json.contains("conv-456"));

        // Without optional fields
        let wake_minimal = ResponderWake {
            request_id: "req-789".into(),
            owner_key: "cd".repeat(32),
            owner_principal_id: "other-principal".into(),
            conversation_id: None,
        };
        let json_minimal = serde_json::to_string(&wake_minimal).unwrap();
        assert!(!json_minimal.contains("conversation_id"));
        assert!(!json_minimal.contains("preview"));
    }

    /// A turn is the mount call. Nothing queues the lungs chat-responder socket.
    #[test]
    fn turn_does_not_wake_the_lungs_chat_responder() {
        let conversations = include_str!("runtime_chat_conversations.rs");
        let chat_link = include_str!("chat_link.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("chat_link.rs keeps production code above the test module");
        assert!(
            !conversations.contains("publish_responder_wake("),
            "submit_turn must not wake the lungs chat responder"
        );
        assert!(
            !chat_link.contains("Command::new("),
            "ChatLink must not spawn Node workers for turns"
        );
        assert!(
            chat_link.contains("chat_sdk.Turn"),
            "ChatLink must name the mount turn"
        );
        let wake_source = include_str!("responder_wake.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("responder_wake.rs keeps production code above the test module");
        assert!(
            !wake_source.contains("chat-responder.sock"),
            "the wake must not dial the lungs chat-responder socket"
        );
    }
}
