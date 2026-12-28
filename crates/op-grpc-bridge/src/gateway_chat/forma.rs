//! MCP requests identify the agent, but carry no gateway session. Allow a
//! design hint only for a single ordinary SDK turn on that agent. Other
//! exchanges (including application generation) have no SDK turn to look up.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use op_plugins::state_plugins::project::ChatMode;
use uuid::Uuid;

#[derive(Default)]
struct Agent {
    active: usize,
    turn: Option<(Uuid, ChatMode)>,
    pending: Option<Uuid>,
}

static AGENTS: LazyLock<Mutex<HashMap<String, Agent>>> = LazyLock::new(Default::default);

/// Dropping the exchange also handles cancellation and early returns.
pub(super) struct Exchange<'a>(&'a str);

pub(super) fn chat(alias: &str, mode: ChatMode, operation: Uuid) -> Exchange<'_> {
    let pending = match mode {
        ChatMode::UiRender => None,
        ChatMode::Personal
        | ChatMode::Project
        | ChatMode::ControlPlane
        | ChatMode::Accountability
        | ChatMode::NotebookLm => Some(operation),
    };
    begin(alias, Some((operation, mode)), pending)
}

pub(super) fn exclude(alias: &str) -> Exchange<'_> {
    begin(alias, None, None)
}

fn begin(alias: &str, turn: Option<(Uuid, ChatMode)>, pending: Option<Uuid>) -> Exchange<'_> {
    if let Ok(mut agents) = AGENTS.lock() {
        let agent = agents.entry(alias.to_owned()).or_default();
        agent.active += 1;
        // The MCP transport has only the agent alias. Once exchanges overlap,
        // neither may admit tools, even after one ends.
        agent.turn = if agent.active == 1 { turn } else { None };
        agent.pending = if agent.active == 1 { pending } else { None };
    }
    Exchange(alias)
}

/// Captured at ingress, before any async lookup can select a later turn.
#[derive(Clone)]
pub(crate) struct ToolTurn {
    alias: String,
    pub(crate) operation: Uuid,
    mode: ChatMode,
}

impl ToolTurn {
    pub(crate) fn capture(alias: &str) -> Option<Self> {
        let (operation, mode) = AGENTS.lock().ok()?.get(alias)?.turn?;
        Some(Self { alias: alias.to_owned(), operation, mode })
    }

    pub(crate) fn control_plane(&self) -> bool {
        self.mode == ChatMode::ControlPlane
    }

    pub(crate) fn is_current(&self) -> bool {
        AGENTS.lock().ok().and_then(|agents| agents.get(&self.alias)?.turn)
            == Some((self.operation, self.mode))
            && crate::chat_stream::turn_consent(self.operation).is_some()
    }
}

impl Drop for Exchange<'_> {
    fn drop(&mut self) {
        let Ok(mut agents) = AGENTS.lock() else { return };
        if let Some(agent) = agents.get_mut(self.0) {
            agent.active -= 1;
            if agent.active == 0 {
                agents.remove(self.0);
            }
        }
    }
}

#[cfg(test)]
fn candidate(alias: &str) -> Option<Uuid> {
    AGENTS.lock().ok()?.get(alias)?.pending
}

/// Claim at most once, after a successful tracked rendering tool call.
pub(crate) fn guidance(alias: &str, parent: Uuid) -> Option<&'static str> {
    let mut agents = AGENTS.lock().ok()?;
    let agent = agents.get_mut(alias)?;
    if agent.pending != Some(parent) {
        return None;
    }
    agent.pending = None;
    Some(include_str!("forma-chat.md"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_matching_ordinary_turn_can_claim_the_hint_once() {
        let alias = "forma_ordinary";
        let id = Uuid::new_v4();
        let _turn = chat(alias, ChatMode::Personal, id);
        assert_eq!(guidance(alias, Uuid::new_v4()), None);
        assert_eq!(guidance(alias, id), Some(include_str!("forma-chat.md")));
        assert_eq!(guidance(alias, id), None);
    }

    #[test]
    fn generator_and_application_exchanges_suppress_overlapping_calls() {
        let alias = "forma_shared";
        let id = Uuid::new_v4();
        let ui = chat(alias, ChatMode::UiRender, Uuid::new_v4());
        assert_eq!(candidate(alias), None);
        let ordinary = chat(alias, ChatMode::Project, id);
        assert_eq!(candidate(alias), None);
        drop(ui);
        assert_eq!(candidate(alias), None);
        drop(ordinary);

        let _next = chat(alias, ChatMode::Project, Uuid::new_v4());
        let call = candidate(alias).unwrap();
        let application = exclude(alias);
        assert_eq!(candidate(alias), None);
        drop(application);
        assert_eq!(guidance(alias, call), None);
    }
}
