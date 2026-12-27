//! Per-description desktop rendezvous. No key is placed in a process-wide
//! registry. Only the exact prepared executor receives this owner handle.

use super::*;
use crate::mounted::desktop as abi;
use crate::mounted::{
    DesktopCommand, DesktopDecision, DesktopPhase, DesktopRefusal, DesktopReport, DesktopRight,
    DesktopStatus,
};
use std::time::Instant;
use tokio::sync::Notify;
use uuid::Uuid;

#[cfg(test)]
mod tests {
    use super::*;

    fn paired() -> DesktopExchange {
        let exchange = DesktopExchange::new(Instant::now() + Duration::from_secs(5));
        let challenge = exchange.offer().unwrap();
        assert!(!exchange.bind_guard(exchange.operation_id()));
        assert!(exchange.bind_guard(challenge));
        assert!(!exchange.bind_guard(challenge));
        assert!(exchange.offer().is_err());
        exchange
    }

    fn preparing() -> DesktopExchange {
        let exchange = paired();
        assert!(exchange.consume(exchange.operation_id()));
        exchange.prepare().unwrap();
        assert!(exchange.0.state.lock().observe(abi::JOIN_AGENT));
        assert!(!exchange.0.state.lock().observe(abi::JOIN_AGENT));
        exchange
    }

    fn submit(exchange: &DesktopExchange, command: DesktopCommand)
        -> tokio::sync::oneshot::Receiver<DesktopDecision>
    {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        exchange.enqueue(command, DecisionReply::Test(sender));
        receiver
    }

    #[tokio::test]
    async fn cancellation_reaches_a_waiting_guard_without_a_receipt_or_reply() {
        let exchange = preparing();
        let other = exchange.clone();
        let pending = submit(&exchange, DesktopCommand::NeedStart(Uuid::new_v4()));
        let request = exchange.request().await.unwrap();
        other.close();
        assert_eq!(pending.await.unwrap(), DesktopDecision::Denied);
        assert!(!request.respond(DesktopDecision::Allowed));
        assert!(!exchange.confirmed().await);
        assert!(exchange.activate(true).is_err());
        assert_eq!(other.status().phase, DesktopPhase::Closed);
        assert!(other.request().await.is_none());
    }

    #[tokio::test]
    async fn expired_binding_wakes_without_waiting_for_a_carrier_event() {
        let exchange = DesktopExchange::new(Instant::now());
        tokio::time::timeout(Duration::from_secs(1), exchange.closed()).await.unwrap();
        assert_eq!(exchange.status().phase, DesktopPhase::Closed);
        assert!(exchange.offer().is_err());
    }

    #[tokio::test]
    async fn failed_confirmation_and_abandoned_auth_queries_fail_closed() {
        let exchange = preparing();
        let reply = submit(&exchange, DesktopCommand::Report(DesktopReport::Existing(Uuid::new_v4())));
        drop(exchange.request().await.unwrap());
        assert_eq!(reply.await.unwrap(), DesktopDecision::Denied);
        assert!(!exchange.confirm(&[0; abi::PROOF_SIZE]));
        assert!(!exchange.live());
        assert!(exchange.activate(true).is_err());
        let abandoned = preparing();
        abandoned.abandon();
        assert!(!abandoned.confirmed().await);
        assert!(!abandoned.live());
    }

    #[tokio::test]
    async fn a_second_start_or_late_ready_cannot_reopen_cancelled_authority() {
        let exchange = preparing();
        let job = Uuid::new_v4();
        let decision = submit(&exchange, DesktopCommand::NeedStart(job));
        assert!(exchange.request().await.unwrap().respond(DesktopDecision::Allowed));
        assert_eq!(decision.await.unwrap(), DesktopDecision::Allowed);
        assert_eq!(submit(&exchange, DesktopCommand::NeedStart(Uuid::new_v4())).await.unwrap(),
            DesktopDecision::Denied);
        assert_eq!(submit(&exchange, DesktopCommand::Report(DesktopReport::Existing(Uuid::new_v4())))
            .await.unwrap(), DesktopDecision::Denied);
        exchange.close();
        assert_eq!(submit(&exchange, DesktopCommand::Ready { job, generation: Uuid::new_v4() })
            .await.unwrap(), DesktopDecision::Denied);
        assert_eq!(exchange.status().phase, DesktopPhase::Closed);
    }

    #[test]
    fn one_peer_cannot_drain_the_other_peers_wakeup() {
        let exchange = preparing();
        let mut state = exchange.0.state.lock();
        assert!(state.observe(abi::OBSERVE));
        assert_eq!(state.unread, 0);
        state.transition(DesktopPhase::ActiveControl);
        assert!(state.observe(abi::AGENT_OBSERVE));
        assert_ne!(state.unread, 0);
        assert!(state.observe(abi::OBSERVE));
        assert_eq!(state.unread, 0);
        state.transition(DesktopPhase::ActiveView);
        assert!(state.observe(abi::OBSERVE));
        assert_ne!(state.unread, 0);
    }

    #[tokio::test]
    async fn job_and_terminal_proofs_are_not_interchangeable() {
        let exchange = preparing();
        let job = Uuid::new_v4();
        let mut reply = submit(&exchange, DesktopCommand::Report(DesktopReport::StartAccepted(job)));
        assert_eq!(reply.try_recv().unwrap(), DesktopDecision::Denied);
        let reply = submit(&exchange, DesktopCommand::NeedStart(job));
        assert!(exchange.request().await.unwrap().respond(DesktopDecision::Allowed));
        assert_eq!(reply.await.unwrap(), DesktopDecision::Allowed);
        let mut wrong = submit(&exchange, DesktopCommand::Report(DesktopReport::StartAccepted(Uuid::new_v4())));
        assert_eq!(wrong.try_recv().unwrap(), DesktopDecision::Denied);
        let reply = submit(&exchange, DesktopCommand::Report(DesktopReport::StartAccepted(job)));
        assert!(exchange.request().await.unwrap().respond(DesktopDecision::Allowed));
        assert_eq!(reply.await.unwrap(), DesktopDecision::Allowed);
        let proof = abi::proof(exchange.operation_id(), 2, &"a".repeat(64)).unwrap();
        assert!(exchange.activate(true).is_err());
        let receipt = op_state_store::method_receipt::MethodExecutionReceipt {
            origin: None,
            success: true,
            plugin_id: dispatch::DESKTOP_PLUGIN.into(),
            method: dispatch::DESKTOP_OPEN.into(),
            operation_id: exchange.operation_id().to_string(),
            event_id: 1,
            event_hash: "b".repeat(64),
            terminal_event_id: 2,
            terminal_event_hash: "a".repeat(64),
            outcome: "completed".into(),
            result: serde_json::json!({"disposition":"start_accepted","access":"control_permitted"}),
        };
        assert!(!exchange.complete(&receipt, false, true));
        assert!(exchange.complete(&receipt, true, true));
        assert!(exchange.activate(true).is_err());
        assert!(exchange.confirm(&proof));
        assert!(!exchange.confirm(&proof));
        assert!(exchange.confirmed().await);
        exchange.activate(true).unwrap();
        let revision = exchange.status().revision;
        // The accepted job and active receipt still authorize no media.
        assert_eq!(submit(&exchange, DesktopCommand::Check(DesktopRight::Capture, revision)).await.unwrap(),
            DesktopDecision::Denied);
        let generation = Uuid::new_v4();
        let wrong_job = DesktopCommand::Ready { job: Uuid::new_v4(), generation };
        assert_eq!(submit(&exchange, wrong_job).await.unwrap(), DesktopDecision::Denied);
        let ready = DesktopCommand::Ready { job, generation };
        let response = submit(&exchange, ready);
        assert!(exchange.request().await.unwrap().respond(DesktopDecision::Allowed));
        assert_eq!(response.await.unwrap(), DesktopDecision::Allowed);
        assert_eq!(submit(&exchange, ready).await.unwrap(), DesktopDecision::Denied);
        let pending = submit(&exchange, DesktopCommand::Check(DesktopRight::Input, revision));
        let request = exchange.request().await.unwrap();
        exchange.downgrade();
        assert!(request.respond(DesktopDecision::Allowed));
        assert_eq!(pending.await.unwrap(), DesktopDecision::Denied);
        assert_eq!(exchange.status().phase, DesktopPhase::ActiveView);
        assert!(exchange.activate(true).is_err());
        let stale = submit(&exchange, DesktopCommand::Check(DesktopRight::Deliver, revision));
        assert_eq!(stale.await.unwrap(), DesktopDecision::Denied);
        let input = submit(&exchange, DesktopCommand::Check(DesktopRight::Input, exchange.status().revision));
        assert_eq!(input.await.unwrap(), DesktopDecision::Denied);
        exchange.abandon();
        assert!(exchange.live());
        exchange.close();
        assert!(!exchange.live());
    }

    #[test]
    fn guard_charges_are_released_once_and_only_on_description_release() {
        let slots = Arc::new(Budget::default());
        let bytes = Arc::new(Budget::default());
        let held = slots.take(HANDLE_LIMIT - 1, HANDLE_LIMIT).unwrap();
        let mut guard = Guard::new(1, 0, &slots, &bytes).unwrap();
        assert!(Guard::new(1, 0, &slots, &bytes).is_err());
        assert!(bytes.take(TOTAL_LIMIT, TOTAL_LIMIT).is_err());
        let exchange = preparing();
        guard.exchange = Some(exchange.clone());
        drop(guard);
        assert!(!exchange.live());
        drop(held);
        assert!(slots.take(HANDLE_LIMIT, HANDLE_LIMIT).is_ok());
        assert!(bytes.take(TOTAL_LIMIT, TOTAL_LIMIT).is_ok());
    }

    #[test]
    fn expiry_close_and_replay_cannot_enter_the_owner() {
        let now = Instant::now();
        let expired = DesktopExchange::new(now);
        assert!(!expired.consume(expired.operation_id()));
        let closed = DesktopExchange::new(now + Duration::from_secs(5));
        closed.close();
        assert!(!closed.consume(closed.operation_id()));
        let unguarded = DesktopExchange::new(now + Duration::from_secs(5));
        assert!(!unguarded.consume(unguarded.operation_id()));
        let current = paired();
        assert!(!current.consume(closed.operation_id()));
        assert!(current.consume(current.operation_id()));
        assert!(!current.consume(current.operation_id()));
    }
}

#[derive(Default)]
enum GuardSlot {
    #[default]
    Empty,
    Offered(Uuid),
    Bound,
}

enum DecisionReply {
    Fuse(ReplyIoctl),
    #[cfg(test)]
    Test(tokio::sync::oneshot::Sender<DesktopDecision>),
}

impl DecisionReply {
    fn send(self, value: DesktopDecision) {
        match self {
            Self::Fuse(reply) => reply.ioctl(value as i32, &[]),
            #[cfg(test)]
            Self::Test(sender) => { let _ = sender.send(value); }
        }
    }
}

struct Pending {
    command: DesktopCommand,
    reply: DecisionReply,
    delivered: bool,
}

#[derive(Default)]
struct State {
    guard: GuardSlot,
    consumed: bool,
    phase: DesktopPhase,
    revision: u64,
    refusal: Option<DesktopRefusal>,
    proof: Option<[u8; abi::PROOF_SIZE]>,
    receipt_offered_at: Option<Instant>,
    confirmed: bool,
    start_requested: bool,
    job: Option<Uuid>,
    ready: bool,
    report: Option<DesktopReport>,
    no_control: bool,
    serial: u64,
    pending: Option<Pending>,
    poll: Option<fuser::PollHandle>,
    agent: bool,
    unread: u8,
}

impl State {
    fn status(&self) -> DesktopStatus {
        DesktopStatus { phase: self.phase, revision: self.revision }
    }

    // A duplicated description has one kernel poll wait queue but two
    // independently registered readers. Acknowledge only the caller's bit.
    fn observe(&mut self, cmd: u32) -> bool {
        match cmd {
            abi::STATUS => {}
            abi::OBSERVE => self.unread &= !1,
            abi::JOIN_AGENT if self.phase == DesktopPhase::Prepare && !self.agent => {
                self.agent = true;
            }
            abi::AGENT_OBSERVE if self.agent => self.unread &= !2,
            _ => return false,
        }
        true
    }

    fn transition(&mut self, phase: DesktopPhase) {
        // Pending → Prepare → Active[Control → View] → Closed. There is
        // no transition out of Closed, and no new authority on a downgrade.
        self.phase = phase;
        self.revision += 1;
        if phase == DesktopPhase::Closed && let Some(pending) = self.pending.take() {
            pending.reply.send(DesktopDecision::Denied);
        }
        self.unread = if self.agent { 3 } else { 1 };
        if let Some(handle) = &self.poll {
            // One FUSE poll key per description. Both copies may already
            // have their epoll interest installed before this transition.
            let _ = handle.clone().notify();
        }
    }

    fn allows(&self, command: DesktopCommand) -> bool {
        let preparing = self.agent && self.phase == DesktopPhase::Prepare && self.report.is_none();
        let active = matches!(self.phase, DesktopPhase::ActiveView | DesktopPhase::ActiveControl);
        match command {
            DesktopCommand::NeedStart(_) => preparing && !self.start_requested,
            DesktopCommand::Report(DesktopReport::StartAccepted(job)) => preparing && self.job == Some(job),
            DesktopCommand::Report(DesktopReport::Existing(_)) => preparing && !self.start_requested,
            DesktopCommand::Report(_) => preparing,
            DesktopCommand::Ready { job, .. } => active && self.job == Some(job) && !self.ready,
            DesktopCommand::ReserveBytes(_) => active && (self.job.is_none() || self.ready),
            DesktopCommand::Check(right, revision) => {
                active && (self.job.is_none() || self.ready) && revision == self.revision
                    && (right != DesktopRight::Input || self.phase == DesktopPhase::ActiveControl)
            }
        }
    }
}

struct Inner {
    operation: Uuid,
    expires: Instant,
    state: Mutex<State>,
    ended: Notify,
    changed: Notify,
    _bytes: Charge,
}

/// One outstanding decision at most. Invalidating the exchange answers a
/// blocked ioctl immediately, even if its owner still holds this request.
pub struct DesktopRequest {
    pub command: DesktopCommand,
    exchange: Option<DesktopExchange>,
    serial: u64,
}

impl DesktopRequest {
    pub fn respond(mut self, decision: DesktopDecision) -> bool {
        self.exchange.take().is_some_and(|exchange| exchange.reply(self.serial, decision))
    }
}

impl Drop for DesktopRequest {
    fn drop(&mut self) {
        if let Some(exchange) = self.exchange.take() {
            exchange.reply(self.serial, DesktopDecision::Denied);
        }
    }
}

#[derive(Clone)]
pub struct DesktopExchange(Arc<Inner>);

impl DesktopExchange {
    #[cfg(test)]
    fn new(expires: Instant) -> Self {
        Self::charged(expires, &Arc::new(Budget::default())).unwrap()
    }

    pub(super) fn charged(expires: Instant, budget: &Arc<Budget>) -> Result<Self, i32> {
        let bytes = budget.take(std::mem::size_of::<Inner>(), TOTAL_LIMIT)?;
        Ok(Self(Arc::new(Inner {
            operation: Uuid::new_v4(),
            expires,
            state: Mutex::new(State { revision: 1, ..State::default() }),
            ended: Notify::new(),
            changed: Notify::new(),
            _bytes: bytes,
        })))
    }

    fn offer(&self) -> Result<Uuid, i32> {
        let mut state = self.0.state.lock();
        if !matches!(state.guard, GuardSlot::Empty) || state.phase != DesktopPhase::Pending
            || Instant::now() >= self.0.expires
        {
            return Err(EACCES);
        }
        let challenge = Uuid::new_v4();
        state.guard = GuardSlot::Offered(challenge);
        Ok(challenge)
    }

    fn bind_guard(&self, challenge: Uuid) -> bool {
        let mut state = self.0.state.lock();
        if !matches!(state.guard, GuardSlot::Offered(id) if id == challenge)
            || state.phase != DesktopPhase::Pending || Instant::now() >= self.0.expires
        {
            return false;
        }
        state.guard = GuardSlot::Bound;
        true
    }

    pub(super) fn writable(&self) -> bool {
        let state = self.0.state.lock();
        matches!(state.guard, GuardSlot::Bound) && state.phase == DesktopPhase::Pending
            && !state.consumed && Instant::now() < self.0.expires
    }

    pub fn operation_id(&self) -> Uuid {
        self.0.operation
    }

    pub fn consume(&self, operation: Uuid) -> bool {
        let mut state = self.0.state.lock();
        if operation != self.0.operation || !matches!(state.guard, GuardSlot::Bound)
            || state.phase != DesktopPhase::Pending || state.consumed || Instant::now() >= self.0.expires
        {
            return false;
        }
        state.consumed = true;
        true
    }

    pub fn live(&self) -> bool {
        let state = self.0.state.lock();
        state.phase != DesktopPhase::Closed && (state.consumed || Instant::now() < self.0.expires)
    }

    pub fn status(&self) -> DesktopStatus {
        self.0.state.lock().status()
    }

    pub fn prepare(&self) -> anyhow::Result<()> {
        let mut state = self.0.state.lock();
        anyhow::ensure!(state.consumed && state.phase == DesktopPhase::Pending, "desktop not admitted");
        state.transition(DesktopPhase::Prepare);
        Ok(())
    }

    /// This is called by the prepared runtime executor only after its own
    /// tracked completion and exact disclosure checks, never by the guest.
    pub fn complete(
        &self,
        receipt: &op_state_store::method_receipt::MethodExecutionReceipt,
        start_accepted: bool,
        control_permitted: bool,
    ) -> bool {
        let Some(proof) = abi::proof(self.operation_id(), receipt.terminal_event_id, &receipt.terminal_event_hash)
        else { return false };
        if receipt.operation_id != self.operation_id().to_string()
            || receipt.validate_attribution(dispatch::DESKTOP_PLUGIN, dispatch::DESKTOP_OPEN).is_err()
        {
            return false;
        }
        let mut state = self.0.state.lock();
        if state.phase != DesktopPhase::Prepare || state.proof.is_some()
            || !matches!((state.report, start_accepted),
                (Some(DesktopReport::Existing(_)), false)
                | (Some(DesktopReport::StartAccepted(_)), true))
        {
            return false;
        }
        state.no_control |= !control_permitted;
        state.proof = Some(proof);
        true
    }

    /// Called once by the FUSE worker after retaining the validated receipt
    /// in this call description, immediately before releasing fsync waiters.
    pub(super) fn offer_receipt(&self) {
        let mut state = self.0.state.lock();
        if state.phase == DesktopPhase::Prepare && state.proof.is_some()
            && state.receipt_offered_at.is_none()
        {
            state.receipt_offered_at = Some(Instant::now());
            self.0.changed.notify_waiters();
        }
    }

    pub async fn receipt_offered(&self) -> Option<Instant> {
        loop {
            let wake = self.0.changed.notified();
            {
                let state = self.0.state.lock();
                if state.phase == DesktopPhase::Closed { return None; }
                if let Some(offered) = state.receipt_offered_at { return Some(offered); }
            }
            wake.await;
        }
    }

    fn confirm(&self, proof: &[u8]) -> bool {
        let mut state = self.0.state.lock();
        if state.phase != DesktopPhase::Prepare || state.confirmed { return false; }
        if state.proof.as_ref().map(|proof| proof.as_slice()) != Some(proof) {
            state.transition(DesktopPhase::Closed);
            self.0.ended.notify_waiters();
            self.0.changed.notify_waiters();
            return false;
        }
        state.confirmed = true;
        self.0.changed.notify_waiters();
        true
    }

    pub async fn confirmed(&self) -> bool {
        loop {
            let wake = self.0.changed.notified();
            {
                let state = self.0.state.lock();
                if state.phase == DesktopPhase::Closed { return false; }
                if state.confirmed { return true; }
            }
            wake.await;
        }
    }

    pub fn activate(&self, control: bool) -> anyhow::Result<()> {
        let mut state = self.0.state.lock();
        anyhow::ensure!(state.phase == DesktopPhase::Prepare && state.confirmed,
            "desktop handoff not confirmed");
        let control = control && !state.no_control;
        state.transition(if control { DesktopPhase::ActiveControl } else { DesktopPhase::ActiveView });
        Ok(())
    }

    pub fn downgrade(&self) {
        let mut state = self.0.state.lock();
        state.no_control = true;
        if state.phase == DesktopPhase::ActiveControl {
            state.transition(DesktopPhase::ActiveView);
        }
    }

    fn enqueue(&self, command: DesktopCommand, reply: DecisionReply) {
        let mut state = self.0.state.lock();
        if !state.allows(command) {
            reply.send(DesktopDecision::Denied);
            return;
        }
        if state.pending.is_some() {
            reply.send(DesktopDecision::Busy);
            return;
        }
        let Some(next) = state.serial.checked_add(1) else {
            reply.send(DesktopDecision::Denied);
            drop(state);
            self.close();
            return;
        };
        state.serial = next;
        state.start_requested |= matches!(command, DesktopCommand::NeedStart(_));
        state.pending = Some(Pending { command, reply, delivered: false });
        self.0.changed.notify_waiters();
    }

    pub async fn request(&self) -> Option<DesktopRequest> {
        loop {
            let wake = self.0.changed.notified();
            {
                let mut state = self.0.state.lock();
                if state.phase == DesktopPhase::Closed { return None; }
                if let Some(pending) = &mut state.pending && !pending.delivered {
                    pending.delivered = true;
                    return Some(DesktopRequest {
                        command: pending.command,
                        exchange: Some(self.clone()),
                        serial: state.serial,
                    });
                }
            }
            wake.await;
        }
    }

    fn reply(&self, serial: u64, decision: DesktopDecision) -> bool {
        let mut state = self.0.state.lock();
        if serial != state.serial { return false; }
        let Some(pending) = state.pending.take() else { return false };
        // A control downgrade during a decision invalidates old checks, not
        // the attachment. Never turn its stale reply into a positive grant.
        let decision = if matches!(pending.command, DesktopCommand::Check(..))
            && !state.allows(pending.command)
        {
            DesktopDecision::Denied
        } else {
            decision
        };
        if decision == DesktopDecision::Allowed {
            match pending.command {
                DesktopCommand::NeedStart(job) => state.job = Some(job),
                DesktopCommand::Report(report) => state.report = Some(report),
                DesktopCommand::Ready { .. } => state.ready = true,
                DesktopCommand::ReserveBytes(_) | DesktopCommand::Check(_, _) => {}
            }
        }
        pending.reply.send(decision);
        true
    }

    fn finish(&self, refusal: Option<DesktopRefusal>, unconfirmed_only: bool) {
        let mut state = self.0.state.lock();
        if state.phase == DesktopPhase::Closed || (unconfirmed_only && state.confirmed) {
            return;
        }
        state.refusal = refusal;
        state.transition(DesktopPhase::Closed);
        self.0.ended.notify_waiters();
        self.0.changed.notify_waiters();
    }

    pub(super) fn abandon(&self) { self.finish(None, true); }
    pub fn refuse(&self, reason: DesktopRefusal) { self.finish(Some(reason), false); }
    pub fn close(&self) { self.finish(None, false); }

    pub async fn closed(&self) {
        let ended = self.0.ended.notified();
        let consumed = {
            let state = self.0.state.lock();
            if state.phase == DesktopPhase::Closed { return; }
            state.consumed
        };
        if consumed {
            ended.await;
            return;
        }
        tokio::select! {
            _ = ended => return,
            _ = tokio::time::sleep_until(self.0.expires.into()) => {
                if !self.0.state.lock().consumed {
                    self.close();
                    return;
                }
            }
        }
        let ended = self.0.ended.notified();
        let closed = self.0.state.lock().phase == DesktopPhase::Closed;
        if !closed { ended.await; }
    }
}

/// Not an `OpenFile`: no read/write buffers, receipt, dispatch, cancellation
/// token or stream endpoint. FD passing transfers just this description.
pub(super) struct Guard {
    pub(super) ino: u64,
    uid: u32,
    exchange: Option<DesktopExchange>,
    _bytes: Charge,
    _slot: Charge,
}

impl Guard {
    pub(super) fn new(ino: u64, uid: u32, slots: &Arc<Budget>, budget: &Arc<Budget>) -> Result<Self, i32> {
        Ok(Self {
            ino,
            uid,
            exchange: None,
            _slot: slots.take(1, HANDLE_LIMIT)?,
            _bytes: budget.take(std::mem::size_of::<Self>(), TOTAL_LIMIT)?,
        })
    }

    pub(super) fn poll(&self, handle: fuser::PollHandle, events: u32, flags: u32, reply: ReplyPoll) {
        let Some(exchange) = &self.exchange else {
            reply.error(EBADF);
            return;
        };
        if flags & !fuser::consts::FUSE_POLL_SCHEDULE_NOTIFY != 0 {
            reply.error(EINVAL);
            return;
        }
        let mut state = exchange.0.state.lock();
        if flags & fuser::consts::FUSE_POLL_SCHEDULE_NOTIFY != 0 {
            state.poll = Some(handle);
        }
        let readable = events & u32::from((libc::POLLIN | libc::POLLRDNORM) as u16);
        let ready = if state.phase == DesktopPhase::Closed {
            readable | libc::POLLHUP as u32
        } else if state.unread != 0 {
            readable
        } else {
            0
        };
        reply.poll(ready);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(exchange) = self.exchange.take() { exchange.close(); }
    }
}

impl TypedFuse {
    pub(super) fn guard_mode(&self, ino: u64, flags: i32) -> bool {
        flags & (libc::O_NONBLOCK | libc::O_ACCMODE) == libc::O_NONBLOCK
            && matches!(self.namespace.node(ino).map(|node| &node.kind),
                Some(NodeKind::CallFile { plugin_id, method }) if dispatch::desktop_open(plugin_id, method))
    }

    pub(super) fn open_guard(&mut self, ino: u64, uid: u32) -> Result<u64, i32> {
        if !self.caller_allowed(uid) || !matches!(&self.route, Some(CallRoute::Local(_)))
            || self.namespace.surface != crate::namespace::Surface::Our
        {
            return Err(EACCES);
        }
        let guard = Guard::new(ino, uid, &self.slots, &self.budget)?;
        self.desktop_guards.try_reserve(1).map_err(|_| libc::ENOMEM)?;
        let fh = self.next_handle();
        self.desktop_guards.insert(fh, guard);
        Ok(fh)
    }

    pub(super) fn desktop_call_ioctl(
        &self, ino: u64, fh: u64, uid: u32, cmd: u32, input: &[u8], out_size: u32,
    ) -> Result<Option<Uuid>, i32> {
        let call = self.open_files.get(&fh).ok_or(EBADF)?.lock();
        if call.node.ino != ino || call.uid != uid || !call.desktop_open() || call.access != libc::O_RDWR {
            return Err(EACCES);
        }
        let exchange = call.desktop.as_ref().ok_or(EACCES)?;
        match cmd {
            abi::OFFER_GUARD if input.is_empty() && out_size == 16 && !call.dirty
                && call.bound_call.is_some() && call.completed.is_none() => exchange.offer().map(Some),
            abi::CONFIRM if input.len() == abi::PROOF_SIZE && out_size == 0
                && call.operation == Some(exchange.operation_id())
                && matches!(call.completed, Some(Ok(_))) && exchange.confirm(input) => Ok(None),
            _ => Err(EACCES),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn guard_ioctl(
        &mut self, ino: u64, fh: u64, uid: u32, flags: u32, cmd: u32,
        input: &[u8], out_size: u32, reply: ReplyIoctl,
    ) {
        let Some(guard) = self.desktop_guards.get_mut(&fh).filter(|guard| guard.ino == ino) else {
            reply.error(EBADF);
            return;
        };
        if flags != 0 {
            reply.error(EINVAL);
            return;
        }
        if cmd == abi::BIND_GUARD {
            if uid != guard.uid || guard.exchange.is_some() || out_size != 16 {
                reply.error(EACCES);
                return;
            }
            let Ok(challenge) = Uuid::from_slice(input) else {
                reply.error(EINVAL);
                return;
            };
            // Search only this mount's capped open-description table, by
            // private offer, never by operation ID or next available call.
            let exchange = self.open_files.values().find_map(|file| {
                let call = file.lock();
                if call.uid != uid || call.node.ino != ino || call.dirty || call.bound_call.is_none() {
                    return None;
                }
                let exchange = call.desktop.as_ref()?;
                exchange.bind_guard(challenge).then(|| exchange.clone())
            });
            let Some(exchange) = exchange else {
                reply.error(EACCES);
                return;
            };
            let operation = exchange.operation_id();
            guard.exchange = Some(exchange);
            reply.ioctl(0, operation.as_bytes());
            return;
        }
        // The authorized opener may transfer this one FD to a different
        // guest UID. These are all the rights it carries after transfer.
        let Some(exchange) = &guard.exchange else {
            reply.error(EACCES);
            return;
        };
        match cmd {
            abi::STATUS | abi::OBSERVE | abi::JOIN_AGENT | abi::AGENT_OBSERVE
                if input.is_empty() && out_size == abi::STATUS_SIZE as u32 => {
                let Some(instance) = self.namespace.instance_uuid.as_deref()
                    .and_then(|id| Uuid::parse_str(id).ok()) else {
                    reply.error(ESTALE);
                    return;
                };
                let mut state = exchange.0.state.lock();
                if !state.observe(cmd) {
                    reply.error(EACCES);
                    return;
                }
                let snapshot = abi::Snapshot {
                    operation: exchange.operation_id(),
                    instance,
                    status: state.status(),
                    refusal: state.refusal,
                };
                drop(state);
                reply.ioctl(0, &snapshot.encode());
            }
            abi::COMMAND if out_size == 0 => match DesktopCommand::decode(input) {
                // A transferred guard never makes the session user the
                // privileged launch owner. Only the original door can commit
                // the one cold-start decision and accepted-job report.
                Some(DesktopCommand::NeedStart(_) | DesktopCommand::Report(DesktopReport::StartAccepted(_)))
                    if uid != guard.uid => reply.error(EACCES),
                Some(command) => exchange.enqueue(command, DecisionReply::Fuse(reply)),
                None => reply.error(EINVAL),
            },
            abi::CLOSE if input.is_empty() && out_size == 0 => {
                exchange.close();
                reply.ioctl(0, &[]);
            }
            _ => reply.error(libc::ENOTTY),
        }
    }
}
