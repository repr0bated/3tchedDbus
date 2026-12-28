//! The human decision on a private proposal is bound to the live mounted
//! browser connection that received it. Only that connection's own
//! descriptor can submit `gemma_brain.decide_ui_proposal`; a copied
//! proposal ID, a header, a client ID, a generated UI event or a model tool
//! cannot. A replaced connection starts with nothing delivered.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use op_plugins::state_plugins::gemma_brain::workspace::{
    UI_PROPOSALS_FIELD, UiDecideProposalInput, UiDecideProposalOutput, UiProposal, UiProposalDecision,
    UiProposalDecisionRecord, UiProposalDisposition, UiProposalStatus,
};
use serde_json::Value;
use uuid::Uuid;

use crate::core::BackendStateUpdate;
use crate::runtime::{BackendContext, BackendOutcome, RuntimeError, VerifiedCaller};

pub(crate) const PLUGIN: &str = "gemma_brain";
pub(crate) const DECIDE: &str = "decide_ui_proposal";

/// Serializes every read-modify-write of a requester's proposals, from
/// publication through the commit of a decision.
pub(crate) static PROPOSALS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) fn is_decision(plugin: &str, method: &str) -> bool {
    plugin == PLUGIN && method == DECIDE
}

/// One accepted browser TLS connection's delivery record. It lives inside
/// that connection's bridge endpoint and ends with it.
pub(crate) struct DecisionCarrier {
    lease: crate::browser_route_generation::Lease,
    principal_id: String,
    session_id: String,
    session_genesis: String,
    ended: AtomicBool,
    /// Per active confirmations subscription: proposal ID to the revision
    /// last delivered on it. Superseded revisions are discarded.
    deliveries: std::sync::Mutex<HashMap<Uuid, BTreeMap<String, u64>>>,
    /// This connection's one Linux provider handshake, if it carries one.
    provider: std::sync::Mutex<Option<crate::desktop_provider::Attachment>>,
}

impl DecisionCarrier {
    pub(crate) fn new(caller: &VerifiedCaller, lease: crate::browser_route_generation::Lease) -> Arc<Self> {
        Arc::new(Self {
            lease,
            principal_id: caller.principal_id.clone(),
            session_id: caller.session_id.clone(),
            session_genesis: caller.session_genesis.clone(),
            ended: AtomicBool::new(false),
            deliveries: std::sync::Mutex::new(HashMap::new()),
            provider: std::sync::Mutex::new(None),
        })
    }

    pub(crate) fn live(&self) -> bool {
        !self.ended.load(Ordering::Acquire) && self.lease.is_active()
    }

    pub(crate) fn lease(&self) -> &crate::browser_route_generation::Lease {
        &self.lease
    }

    pub(crate) fn provider(&self) -> &std::sync::Mutex<Option<crate::desktop_provider::Attachment>> {
        &self.provider
    }

    pub(crate) fn end(&self) {
        self.ended.store(true, Ordering::Release);
        if let Ok(mut deliveries) = self.deliveries.lock() {
            deliveries.clear();
        }
        if let Ok(mut provider) = self.provider.lock() {
            *provider = Some(crate::desktop_provider::Attachment::Spent);
        }
    }

    /// The same authenticated human, session and login as the connection.
    pub(crate) fn same_caller(&self, caller: &VerifiedCaller) -> bool {
        caller.principal_id == self.principal_id
            && caller.session_id == self.session_id
            && caller.session_genesis == self.session_genesis
    }

    /// Record what one subscription just delivered on this connection.
    pub(crate) fn deliver(&self, subscription: Uuid, open: &BTreeMap<String, UiProposal>) -> Result<(), i32> {
        if !self.live() {
            return Err(libc::EPIPE);
        }
        let delivered = open.iter().map(|(id, proposal)| (id.clone(), proposal.revision)).collect();
        self.deliveries.lock().map_err(|_| libc::EIO)?.insert(subscription, delivered);
        Ok(())
    }

    /// A dropped subscription can no longer support a decision.
    pub(crate) fn retire(&self, subscription: Uuid) {
        if let Ok(mut deliveries) = self.deliveries.lock() {
            deliveries.remove(&subscription);
        }
    }

    fn delivered(&self, proposal_id: &str, revision: u64) -> bool {
        self.live()
            && self.deliveries.lock().is_ok_and(|deliveries| {
                deliveries.values().any(|open| open.get(proposal_id) == Some(&revision))
            })
    }

    /// One gesture per delivery: the same view cannot decide twice.
    fn spend(&self, proposal_id: &str) {
        if let Ok(mut deliveries) = self.deliveries.lock() {
            for open in deliveries.values_mut() {
                open.remove(proposal_id);
            }
        }
    }
}

/// Attached only by the mounted carrier paths, for exactly the call file's
/// own operation. Never deserialized, copied from a request or inherited by
/// a nested call.
#[derive(Clone)]
pub(crate) struct UiDecisionProof {
    pub(crate) operation: Uuid,
    pub(crate) carrier: Arc<DecisionCarrier>,
}

fn has_live_carrier(caller: &VerifiedCaller, operation: Uuid) -> bool {
    caller.ui_decision.as_ref().is_some_and(|proof| {
        proof.operation == operation && proof.carrier.live() && proof.carrier.same_caller(caller)
    })
}

/// Reject before admission any decision that did not arrive on a carrier.
pub(crate) fn require_carrier(caller: &VerifiedCaller, operation: Uuid) -> Result<(), RuntimeError> {
    if !has_live_carrier(caller, operation) || !caller.call_path().is_empty() {
        return Err(RuntimeError::denied(
            "a proposal decision requires the live browser connection that received it",
        ));
    }
    Ok(())
}

/// Verify inside native dispatch that the decision is still bound to its live
/// connection and is running as the single top-level call.
pub(crate) fn require_dispatched_carrier(caller: &VerifiedCaller, operation: Uuid) -> Result<(), RuntimeError> {
    let top_level = matches!(
        caller.call_path(),
        [(plugin, method)] if plugin == PLUGIN && method == DECIDE
    );
    if !has_live_carrier(caller, operation) || !top_level {
        return Err(RuntimeError::denied(
            "a proposal decision requires the live browser connection that received it",
        ));
    }
    Ok(())
}

/// Accept or decline one delivered, still-pending proposal revision.
pub(crate) async fn decide(ctx: &BackendContext<'_>, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    require_dispatched_carrier(ctx.caller, ctx.operation_id)?;
    let proof = ctx.caller.ui_decision.as_ref().expect("checked above");
    let input: UiDecideProposalInput = serde_json::from_value(args.clone())
        .map_err(|error| RuntimeError::before_effect(error.into()))?;
    let canonical = Uuid::parse_str(&input.proposal_id).ok().map(|id| id.to_string());
    if canonical.as_deref() != Some(input.proposal_id.as_str()) {
        return Err(RuntimeError::before_effect(anyhow::anyhow!("proposal_id is not a canonical UUID")));
    }
    let guard = PROPOSALS.lock().await;
    if !proof.carrier.delivered(&input.proposal_id, input.revision) {
        return Err(RuntimeError::denied("this proposal revision was not delivered to this connection"));
    }
    let scope = ctx.caller.private_scope();
    let path = op_plugins::canonical::plugin_path(PLUGIN);
    let current = ctx.runtime.core()
        .backend_snapshot(&scope, PLUGIN, &path)
        .map_err(|error| RuntimeError::before_effect(error.into()))?;
    let mut proposals: BTreeMap<String, UiProposal> = match current
        .as_ref()
        .and_then(|snapshot| snapshot.state.get(UI_PROPOSALS_FIELD))
    {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|error| RuntimeError::before_effect(error.into()))?,
    };
    let now = chrono::Utc::now().timestamp();
    proposals.retain(|_, proposal| proposal.is_live(now));
    let open = proposals.get(&input.proposal_id)
        .is_some_and(|proposal| proposal.revision == input.revision && proposal.is_open(now));
    if !open {
        proof.carrier.spend(&input.proposal_id);
        return Err(RuntimeError::denied("the proposal is no longer pending at this revision"));
    }
    let disposition = match input.decision {
        UiProposalDecision::Decline => {
            proposals.remove(&input.proposal_id);
            UiProposalDisposition::Declined
        }
        UiProposalDecision::Accept => {
            let proposal = proposals.get_mut(&input.proposal_id).expect("checked above");
            proposal.status = UiProposalStatus::Accepted;
            proposal.decision = Some(UiProposalDecisionRecord {
                operation_id: ctx.operation_id.to_string(),
                decided_at: now,
            });
            UiProposalDisposition::Accepted
        }
    };
    proof.carrier.spend(&input.proposal_id);
    let output = serde_json::to_value(UiDecideProposalOutput {
        proposal_id: input.proposal_id,
        revision: input.revision,
        disposition,
    })
    .map_err(|error| RuntimeError::before_effect(error.into()))?;
    Ok(BackendOutcome {
        result: output,
        state: BackendStateUpdate::Fields(serde_json::json!({ UI_PROPOSALS_FIELD: proposals })),
        scope,
        additional: Vec::new(),
        // Hold the proposal lock until the decision is committed.
        guard: Some(Box::new(guard)),
    })
}

/// The proposal an accepted decision released, read back from its result.
pub(crate) fn accepted(result: &Value) -> Option<String> {
    let output: UiDecideProposalOutput = serde_json::from_value(result.clone()).ok()?;
    (output.disposition == UiProposalDisposition::Accepted).then_some(output.proposal_id)
}

/// Re-admit the original action of one accepted proposal, as its requester,
/// under the effect operation ID reserved when it was proposed. Runtime
/// consumes the acceptance once and only if fresh resolution reproduces the
/// accepted action. A chat proposal resumes only with its original turn
/// linkage and a fresh JEV admission; otherwise nothing runs and a fresh
/// request is required. The effect is never reissued to resume chat.
pub(crate) async fn readmit(
    runtime: Arc<crate::runtime::Runtime>,
    requester: VerifiedCaller,
    proposal_id: String,
) {
    let mut caller = requester.for_background();
    caller.ui_decision = None;
    let proposal = {
        let _serialized = PROPOSALS.lock().await;
        let scope = caller.private_scope();
        let path = op_plugins::canonical::plugin_path(PLUGIN);
        let snapshot = match runtime.core().backend_snapshot(&scope, PLUGIN, &path) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tracing::warn!(%error, "accepted proposal unreadable; nothing re-admitted");
                return;
            }
        };
        snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.state.get(UI_PROPOSALS_FIELD))
            .and_then(|proposals| proposals.get(&proposal_id))
            .and_then(|proposal| serde_json::from_value::<UiProposal>(proposal.clone()).ok())
    };
    let Some(proposal) = proposal.filter(|proposal| {
        proposal.status == UiProposalStatus::Accepted && proposal.decision.is_some()
    }) else {
        tracing::warn!(proposal_id, "accepted proposal is gone; nothing re-admitted");
        return;
    };
    let Ok(effect) = Uuid::parse_str(&proposal.effect_operation_id) else {
        tracing::warn!(proposal_id, "accepted proposal has no valid effect operation");
        return;
    };
    if let op_plugins::state_plugins::gemma_brain::workspace::UiProposalOrigin::Chat { turn_operation_id } =
        &proposal.origin
    {
        let Ok(turn) = Uuid::parse_str(turn_operation_id) else {
            tracing::warn!(proposal_id, "chat linkage invalid; a fresh request is required");
            return;
        };
        caller.set_parent_operation_id(turn);
        let judged = format!(
            "{}.{} {}",
            proposal.action.plugin,
            proposal.action.method,
            serde_json::to_string(&proposal.action.arguments).unwrap_or_default()
        );
        match crate::jev::admit_sealed(&runtime, "confirmed tool call", &judged).await {
            Ok(crate::jev::Verdict::Admit) => {}
            Ok(crate::jev::Verdict::Refuse(_)) | Err(_) => {
                tracing::warn!(proposal_id, "chat continuation not admitted; a fresh request is required");
                return;
            }
        }
    }
    caller.ui_release = Some(proposal.proposal_id.clone());
    let action = proposal.action;
    match runtime.call(caller, &action.plugin, &action.method, action.arguments, effect).await {
        Ok(completed) => tracing::info!(
            proposal_id, operation_id = %effect, outcome = %completed.receipt.outcome,
            "accepted proposal executed once"
        ),
        Err(error) => tracing::warn!(proposal_id, operation_id = %effect, %error, "accepted proposal not executed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser_route_generation::{ExactBindingFingerprint, Registry};

    fn proposal(id: &str, revision: u64) -> UiProposal {
        serde_json::from_value(serde_json::json!({
            "proposal_id": id, "revision": revision, "effect_operation_id": "e", "request_operation_id": "r",
            "origin": {"kind": "direct"},
            "action": {"plugin": "service", "method": "shutdown", "arguments": {"name": "x"},
                "arguments_digest": "d", "schema_hash": "h", "scope": "host", "target": "host-a",
                "resource": null, "binding_revision": 3, "resources_revision": 5},
            "impact": "Stops x on this host.", "created_at": 0, "expires_at": i64::MAX, "status": "pending"
        }))
        .unwrap()
    }

    fn open(id: &str, revision: u64) -> BTreeMap<String, UiProposal> {
        BTreeMap::from([(id.to_owned(), proposal(id, revision))])
    }

    #[test]
    fn only_the_connection_that_received_a_revision_can_decide_it_once() {
        let routes = Registry::new();
        let caller = crate::runtime::caller_fixture();
        let fingerprint = ExactBindingFingerprint::from_bytes([1; 32]);
        let lease = routes.replace(&caller.session_id, fingerprint, i64::MAX).unwrap();
        let carrier = DecisionCarrier::new(&caller, lease.clone());
        let elsewhere = DecisionCarrier::new(&caller, lease);
        let id = Uuid::new_v4().to_string();
        let subscription = Uuid::new_v4();

        carrier.deliver(subscription, &open(&id, 2)).unwrap();
        assert!(carrier.delivered(&id, 2));
        // A superseded revision and a copied ID on another connection.
        assert!(!carrier.delivered(&id, 1));
        assert!(!elsewhere.delivered(&id, 2));
        // One gesture per delivery.
        carrier.spend(&id);
        assert!(!carrier.delivered(&id, 2));
        // A dropped subscription no longer supports a decision.
        carrier.deliver(subscription, &open(&id, 2)).unwrap();
        carrier.retire(subscription);
        assert!(!carrier.delivered(&id, 2));
        // A new login generation ends the old connection's deliveries.
        carrier.deliver(subscription, &open(&id, 2)).unwrap();
        routes.replace(&caller.session_id, fingerprint, i64::MAX).unwrap();
        assert!(!carrier.live());
        assert!(!carrier.delivered(&id, 2));
        assert_eq!(carrier.deliver(subscription, &open(&id, 2)), Err(libc::EPIPE));
    }

    #[test]
    fn only_an_accepted_disposition_releases_a_proposal() {
        let id = Uuid::new_v4().to_string();
        let accepted_output = serde_json::json!({"proposal_id": id, "revision": 1, "disposition": "accepted"});
        assert_eq!(accepted(&accepted_output).as_deref(), Some(id.as_str()));
        let declined = serde_json::json!({"proposal_id": id, "revision": 1, "disposition": "declined"});
        assert_eq!(accepted(&declined), None);
        // A generated or forged result shape releases nothing.
        assert_eq!(accepted(&serde_json::json!({"proposal_id": id, "disposition": "accepted"})), None);
        assert_eq!(accepted(&serde_json::json!({"result": accepted_output})), None);
    }

    #[test]
    fn a_decision_requires_its_own_live_carrier_proof_for_this_operation() {
        let routes = Registry::new();
        let caller = crate::runtime::caller_fixture();
        let lease = routes
            .replace(&caller.session_id, ExactBindingFingerprint::from_bytes([2; 32]), i64::MAX)
            .unwrap();
        let operation = Uuid::new_v4();
        // Ordinary invocation: no carrier at all.
        assert!(require_carrier(&caller, operation).is_err());

        let carrier = DecisionCarrier::new(&caller, lease.clone());
        let mut bound = caller.clone();
        bound.ui_decision = Some(UiDecisionProof { operation, carrier: carrier.clone() });
        assert!(require_carrier(&bound, operation).is_ok());
        // Another operation ID, as a copied or replayed call would present.
        assert!(require_carrier(&bound, Uuid::new_v4()).is_err());

        // A connection of a different sender or session cannot decide.
        let mut stranger = caller.clone();
        stranger.session_id = Uuid::new_v4().to_string();
        let foreign = DecisionCarrier::new(&stranger, lease);
        let mut forged = caller.clone();
        forged.ui_decision = Some(UiDecisionProof { operation, carrier: foreign });
        assert!(require_carrier(&forged, operation).is_err());

        // Dispatch requires the exact single top-level call path pushed by runtime::call.
        assert!(require_dispatched_carrier(&bound, operation).is_err());
        let dispatched = bound.clone().with_call_path(vec![(PLUGIN.into(), DECIDE.into())]);
        assert!(require_carrier(&dispatched, operation).is_err());
        assert!(require_dispatched_carrier(&dispatched, operation).is_ok());
        let wrong = bound.clone().with_call_path(vec![(PLUGIN.into(), "other".into())]);
        assert!(require_dispatched_carrier(&wrong, operation).is_err());
        let nested = bound.clone().with_call_path(vec![
            ("outer".into(), "call".into()),
            (PLUGIN.into(), DECIDE.into()),
        ]);
        assert!(require_dispatched_carrier(&nested, operation).is_err());

        // An ended connection cannot decide.
        carrier.end();
        assert!(require_carrier(&bound, operation).is_err());
        assert!(require_dispatched_carrier(&dispatched, operation).is_err());
    }
}
