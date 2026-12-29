//! Skill names in the committed intent are exact IDs, not prompt directives.
//! The step may also select an offered piece by handle. Neither path grants a call.
use crate::{
    agent::{AgentActionKind as Action, AgentRecord, EvidenceRef, MessageRecord, WorkstackRecord},
    dynamic::{AgentPiece, PieceKind, PieceSource},
    step::{FactBinding, FactsBuilder, OrderedFacts, StepAction},
    unified::GLOBAL_REGISTRY,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::Value;
use std::sync::LazyLock;

/// The six historical constraints, with their values typed at definition time.
#[derive(Clone, Copy, Serialize)]
pub enum Rule {
    RequireArgument(&'static str, &'static str),
    ForbidArgument(&'static str, &'static str),
    RequireBefore(&'static str, &'static str),
    RequireAfter(&'static str, &'static str),
    MaxExecutions(&'static str, u32),
    RequireConfirmation(&'static str),
}

#[derive(Serialize)]
pub struct Seed {
    pub id: &'static str,
    pub priority: i32,
    pub category: &'static str,
    pub description: &'static str,
    pub prompt: &'static str,
    pub required_tools: &'static [&'static str],
    pub variables: &'static [(&'static str, &'static str)],
    pub rules: &'static [Rule],
}

// Original op-chat defaults. Required tools and variables describe expertise,
// never operations to offer, argument defaults or environment variables to set.
pub const DEFAULTS: &[Seed] = &[
    Seed {
        id: "security_audit", priority: 20, category: "security",
        description: "Security-focused code review",
        prompt: "Check for: SQL injection, XSS, CSRF, path traversal, secrets in code.",
        required_tools: &[], variables: &[], rules: &[Rule::RequireConfirmation("*")],
    },
    Seed {
        id: "tdd_workflow", priority: 15, category: "methodology",
        description: "Test-Driven Development workflow",
        prompt: "Follow Red-Green-Refactor: 1) Write failing test, 2) Minimal code to pass, 3) Refactor.",
        required_tools: &[], variables: &[], rules: &[],
    },
    Seed {
        id: "python_debugging", priority: 10, category: "debugging",
        description: "Enhanced Python debugging capabilities",
        prompt: "When debugging Python code, use pdb breakpoints and inspect variables systematically.",
        required_tools: &["agent_python_pro"], variables: &[("debug_level", "verbose")], rules: &[],
    },
    Seed {
        id: "rust_optimization", priority: 10, category: "optimization",
        description: "Rust performance optimization guidance",
        prompt: "Focus on zero-cost abstractions, avoid unnecessary allocations, use iterators.",
        required_tools: &["agent_rust_pro"], variables: &[], rules: &[],
    },
    Seed {
        id: "ovs_networking", priority: 10, category: "networking",
        description: "Open vSwitch networking expertise",
        prompt: "Reference only. Use OVSDB JSON-RPC for bridge/port management, never ovs-vsctl. Bridge creation belongs to ovsdb_bridge.create_bridge; bridge listing to rovs_commands.list_bridges.",
        required_tools: &[], variables: &[], rules: &[],
    },
    Seed {
        id: "systemd_management", priority: 10, category: "system",
        description: "Host runit service management reference",
        prompt: "Reference only. Before a change, service.inspect requires a name and its result must name the same service. The host pilot supports service.run (start without argument overrides) and service.shutdown (orderly stop only). Restart is unsupported; do not simulate it.",
        required_tools: &[], variables: &[], rules: &[],
    },
    Seed {
        id: "documentation", priority: 5, category: "documentation",
        description: "Comprehensive documentation generation",
        prompt: "Generate clear docstrings, README sections, and API documentation.",
        required_tools: &[], variables: &[], rules: &[],
    },
];

const TDD: &str = "tdd-orchestrator";
const REVIEW: &str = "code-review-orchestrator";

struct Expertise {
    id: &'static str,
    priority: i32,
    rules: &'static [Rule],
    piece: AgentPiece,
    pin: String,
}

impl Expertise {
    fn new(id: &'static str, priority: i32, rules: &'static [Rule], path: &str, body: String) -> Result<Self> {
        let source_digest = super::digest(&("OF3-v1", id, priority, rules, path, &body))?;
        let pin = format!("skill:{id}:{source_digest}");
        let piece = AgentPiece {
            id: format!("skill:{id}"), kind: PieceKind::Knowledge,
            domains: vec![id.to_owned()], tags: Vec::new(), title: id.replace(['_', '-'], " "),
            body: body.into(),
            source: PieceSource::Historical { agent_id: id.into(), path: path.into(), source_digest },
        };
        Ok(Self { id, priority, rules, piece, pin })
    }
}

// Read phase names, actors, argument templates and conditions from T1 itself.
// Never run its legacy executor or synthesize an executable graph from a seed.
static PIECES: LazyLock<Result<Vec<Expertise>>> = LazyLock::new(|| {
    let mut pieces = Vec::with_capacity(DEFAULTS.len() + 2);
    for seed in DEFAULTS {
        pieces.push(Expertise::new(seed.id, seed.priority, seed.rules,
            "crates/op-chat/src/orchestration/skills.rs", serde_json::to_string(seed)?)?);
    }
    for (id, path) in [
        (TDD, "crates/op-agents/src/unified/orchestration/tdd_orchestrator.rs"),
        (REVIEW, "crates/op-agents/src/unified/orchestration/code_review_orchestrator.rs"),
    ] {
        let workflow = GLOBAL_REGISTRY.get(id).context("workflow seed missing")?;
        let phases = workflow.workflow_steps();
        ensure!(!phases.is_empty(), "workflow seed lacks phases");
        let body = format!("Planning only. Test and lint steps require explicit owner permission. {}",
            serde_json::to_string(&phases)?);
        pieces.push(Expertise::new(id, 15, &[], path, body)?);
    }
    pieces.sort_by_key(|s| std::cmp::Reverse(s.priority));
    Ok(pieces)
});

fn seeds() -> Result<&'static [Expertise]> {
    PIECES.as_deref().map_err(|e| anyhow::anyhow!("skill seed unavailable: {e}"))
}

fn pinned(ws: &WorkstackRecord, seed: &Expertise) -> bool {
    ws.decision.as_ref().is_some_and(|d| d.chosen_pins.contains(&seed.pin))
}

// Exact existing skill IDs, including the T1 registry source handed to a
// specialist. Never infer a mandatory restriction or permission from goal text.
fn requested(ws: &WorkstackRecord, id: &str) -> bool {
    ws.intent.constraints.iter().any(|name| name == id)
        || ws.intent.source_refs.iter().any(|source| {
            source.source_id.strip_prefix("native:registry:") == Some(id)
        })
}

fn selected(ws: &WorkstackRecord, seed: &Expertise) -> bool {
    requested(ws, seed.id) || pinned(ws, seed)
        || (seed.id == TDD && requested(ws, "tdd_workflow"))
        || (seed.id == "tdd_workflow" && requested(ws, TDD))
}

fn component_matches(skill: &str, component: &str) -> bool {
    match skill {
        "ovs_networking" => matches!(component, "plugin:ovsdb_bridge" | "plugin:rovs_commands"),
        "systemd_management" => component == "plugin:service"
            || component.strip_prefix("service:").is_some_and(|name| !name.is_empty()),
        _ => false,
    }
}

fn relevant(agent: &AgentRecord, ws: &WorkstackRecord, seed: &Expertise) -> bool {
    if selected(ws, seed) {
        return true;
    }
    let extension = match seed.id {
        "python_debugging" => "py",
        "rust_optimization" => "rs",
        "documentation" => "md",
        _ => return agent.components.iter().any(|component| component_matches(seed.id, component)),
    };
    ws.intent.resources.iter().any(|path| {
        std::path::Path::new(path).extension().is_some_and(|ext| ext == extension)
    })
}

/// The ordinal and priority are numeric facts only. A reference is private to
/// this call; a changed rule or phase invalidates a prior selection.
pub fn offer(agent: &AgentRecord, ws: &WorkstackRecord, _message: &MessageRecord, facts: &mut FactsBuilder) -> Result<()> {
    let seeds = seeds()?;
    if let Some(decision) = &ws.decision {
        for pin in &decision.chosen_pins {
            ensure!(!pin.starts_with("skill:") || seeds.iter().any(|s| &s.pin == pin), "selected skill changed");
        }
    }
    for (index, seed) in seeds.iter().enumerate() {
        if relevant(agent, ws, seed) {
            facts.offer_skill(seed.pin.clone(), seed.priority, index as u32 + 1)?;
        }
    }
    Ok(())
}

fn chosen<'a>(facts: &'a OrderedFacts, action: &StepAction) -> Option<&'a str> {
    match facts.binding(action.tertiary) {
        Some(FactBinding::TextRef { reference }) => Some(reference),
        _ => None,
    }
}

/// Persist the resolved content pin, never a turn-local handle. Include
/// mandatory constraints even when the step does not choose an optional piece.
pub fn remember(ws: &mut WorkstackRecord, facts: &OrderedFacts, actions: &[StepAction]) {
    // offer and admit have already validated the immutable seed set.
    let Ok(seeds) = seeds() else { return };
    for seed in seeds {
        if !pinned(ws, seed)
            && (selected(ws, seed) || actions.iter().any(|a| chosen(facts, a) == Some(seed.pin.as_str())))
            && let Some(decision) = &mut ws.decision
        {
            decision.chosen_pins.push(seed.pin.clone());
        }
    }
}

/// The specialist assembler quotes these as optional knowledge under the
/// existing context budget. Omitting text never omits the corresponding rule.
pub fn selected_pieces(_agent: &AgentRecord, ws: &WorkstackRecord) -> Vec<AgentPiece> {
    PIECES.iter().flatten().filter(|seed| selected(ws, seed)).map(|seed| seed.piece.clone()).collect()
}

fn matches_tool(target: &str, operation: &str) -> bool {
    target == "*" || target == operation
}

fn check_rule(rule: Rule, evidence: &[EvidenceRef], operation: &str, args: &Value, finishing: bool) -> Result<bool> {
    // An earlier proposed action is not evidence. Only a committed successful
    // result can satisfy an ordering requirement; failed calls still count.
    let latest = |target: &str| evidence.iter().rposition(|e| {
        e.satisfied && e.digest.is_some() && matches_tool(target, &e.kind)
    });
    match rule {
        Rule::RequireAfter(target, after) if finishing => {
            if let Some(first) = latest(target) {
                ensure!(latest(after).is_some_and(|last| last > first), "skill requires a later completed operation");
            }
        }
        Rule::RequireArgument(target, key) if !finishing && matches_tool(target, operation) => {
            ensure!(args.get(key).is_some(), "skill requires argument {key}");
        }
        Rule::ForbidArgument(target, key) if !finishing && matches_tool(target, operation) => {
            ensure!(args.get(key).is_none(), "skill forbids argument {key}");
        }
        Rule::RequireBefore(target, before) if !finishing && matches_tool(target, operation) => {
            ensure!(latest(before).is_some(), "skill requires a prior completed operation");
        }
        Rule::MaxExecutions(target, limit) if !finishing && matches_tool(target, operation) => {
            let count = evidence.iter().filter(|e| matches_tool(target, &e.kind)).count();
            ensure!(count < limit as usize, "skill execution limit reached");
        }
        Rule::RequireConfirmation(target) if !finishing && matches_tool(target, operation) => return Ok(true),
        _ => {}
    }
    Ok(false)
}

/// Check every action before the controller commits any of them. The controller
/// permits only one effect per answer and owns the one-use approval checkpoint.
pub fn needs_confirmation(
    agent: &AgentRecord, ws: &WorkstackRecord, message: &MessageRecord,
    facts: &OrderedFacts, actions: &[StepAction],
) -> Result<bool> {
    let seeds = seeds()?;
    let mut confirm = false;
    for action in actions {
        if let Some(pin) = chosen(facts, action) {
            ensure!(seeds.iter().any(|s| s.pin == pin && relevant(agent, ws, s)), "unoffered skill");
        }
    }
    let active = |s: &Expertise| selected(ws, s)
        || actions.iter().any(|a| chosen(facts, a) == Some(s.pin.as_str()));
    if !seeds.iter().any(active) {
        return Ok(false);
    }
    for action in actions {
        // Confirmation is for the concrete tool or workflow the caller pinned.
        // Internal thinking and message delivery never consume that approval.
        let finishing = matches!(action.kind, Action::Finish | Action::Reply);
        let mut args = &Value::Null;
        let name;
        let operation = match action.kind {
            Action::Call => {
                let Some(FactBinding::Operation { plugin_id, method, .. }) = facts.binding(action.target)
                    else { anyhow::bail!("skill needs a bound operation") };
                if plugin_id == "agents" && method == "think" {
                    continue;
                }
                let request = &message.payload["operation"];
                ensure!(request["plugin_id"].as_str() == Some(plugin_id.as_str())
                    && request["method"].as_str() == Some(method.as_str())
                    && request["arguments"].is_object(), "skill operation mismatch");
                args = &request["arguments"];
                name = format!("{plugin_id}.{method}");
                name.as_str()
            }
            Action::Run => {
                let Some(FactBinding::Workflow { workflow_id }) = facts.binding(action.target)
                    else { anyhow::bail!("skill needs a bound workflow") };
                ensure!(message.payload["workflow_id"].as_str() == Some(workflow_id.as_str()),
                    "skill workflow mismatch");
                args = &message.payload;
                "workflows.run_workflow"
            }
            Action::Finish | Action::Reply => "",
            _ => continue,
        };
        for seed in seeds {
            if !active(seed) {
                continue;
            }
            for &rule in seed.rules {
                confirm |= check_rule(rule, &ws.evidence, operation, args, finishing)?;
            }
        }
    }
    Ok(confirm && !owner_confirmed(message))
}

/// Only the controller's single-use checkpoint resume stamps the original
/// request envelope. Neither a nested argument nor skill text is approval.
pub fn owner_confirmed(message: &MessageRecord) -> bool {
    message.payload["_approved_by_owner"] == true
        && message.payload["_approved_checkpoint"].as_str().is_some_and(|id| !id.is_empty())
}

pub fn admit(
    agent: &AgentRecord, ws: &WorkstackRecord, message: &MessageRecord,
    facts: &OrderedFacts, actions: &[StepAction],
) -> Result<()> {
    ensure!(!needs_confirmation(agent, ws, message, facts, actions)?, "skill requires owner confirmation");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn result(kind: &str, satisfied: bool) -> EvidenceRef {
        EvidenceRef {
            kind: kind.into(), reference: kind.into(), satisfied,
            digest: Some("a".repeat(64)),
        }
    }

    #[test]
    fn historical_skills_cover_the_sealed_components_without_aliases_or_calls() {
        assert!(component_matches("systemd_management", "plugin:service"));
        assert!(component_matches("systemd_management", "service:example"));
        assert!(!component_matches("systemd_management", "plugin:systemd"));
        assert!(!component_matches("systemd_management", "service:"));
        assert!(component_matches("ovs_networking", "plugin:ovsdb_bridge"));
        assert!(component_matches("ovs_networking", "plugin:rovs_commands"));
        assert!(!component_matches("ovs_networking", "plugin:ovs"));
        assert!(!matches_tool("systemd_restart", "service.run"));
        assert!(!matches_tool("systemd_restart", "service.shutdown"));
    }

    #[test]
    fn only_a_successful_search_allows_context_and_failed_attempts_still_count() {
        let before = Rule::RequireBefore("cognitive.code_context", "cognitive.code_search");
        let context = "cognitive.code_context";
        let search = "cognitive.code_search";
        assert!(check_rule(before, &[result(search, false)], context, &Value::Null, false).is_err());
        assert!(check_rule(before, &[result(search, true)], context, &Value::Null, false).is_ok());
        assert!(check_rule(Rule::MaxExecutions(context, 1), &[result(context, false)],
            context, &Value::Null, false).is_err());
    }

    #[test]
    fn later_evidence_cannot_be_substituted_by_an_earlier_check() {
        let rule = Rule::RequireAfter("cognitive.code_search", "cognitive.code_context");
        let mut history = vec![result("cognitive.code_context", true), result("cognitive.code_search", true)];
        assert!(check_rule(rule, &history, "", &Value::Null, true).is_err());
        history.push(result("cognitive.code_context", true));
        assert!(check_rule(rule, &history, "", &Value::Null, true).is_ok());
    }

    #[test]
    fn confirmation_and_argument_checks_do_not_trust_input_flags() {
        const EXEC: &str = "identity_sled.execute_in_owned_container";
        let args = json!({"approved":true,"force":null});
        assert!(check_rule(Rule::RequireConfirmation("*"), &[], EXEC, &args, false).unwrap());
        assert!(check_rule(Rule::RequireArgument(EXEC, "path"), &[], EXEC, &args, false).is_err());
        assert!(check_rule(Rule::ForbidArgument(EXEC, "force"), &[], EXEC, &args, false).is_err());
    }
}
