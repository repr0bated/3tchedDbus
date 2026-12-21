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
    begin(alias, pending)
}

pub(super) fn exclude(alias: &str) -> Exchange<'_> {
    begin(alias, None)
}

fn begin(alias: &str, pending: Option<Uuid>) -> Exchange<'_> {
    if let Ok(mut agents) = AGENTS.lock() {
        let agent = agents.entry(alias.to_owned()).or_default();
        agent.active += 1;
        // On overlap, withhold advice for both turns, even after one ends.
        agent.pending = if agent.active == 1 { pending } else { None };
    }
    Exchange(alias)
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

/// Capture before resolving the caller. A later turn cannot inherit a call.
pub(crate) fn candidate(alias: &str) -> Option<Uuid> {
    AGENTS.lock().ok()?.get(alias)?.pending
}

/// Claim at most once, after a successful tracked rendering tool call.
pub(crate) fn guidance(alias: &str, candidate: Option<Uuid>, parent: Uuid) -> Option<&'static str> {
    if candidate? != parent {
        return None;
    }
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
        let call = candidate(alias);
        assert_eq!(guidance(alias, call, Uuid::new_v4()), None);
        assert_eq!(guidance(alias, call, id), Some(include_str!("forma-chat.md")));
        assert_eq!(guidance(alias, call, id), None);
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
        assert_eq!(guidance(alias, Some(call), call), None);
    }
}
