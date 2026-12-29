//! Shared authenticated execution owner for the TLS door and the identity-bound plugins bus.
//! Native effects outlive a disconnected transport, and only committed backend
//! observations enter SHM. A lost response is recovered by operation id, not replay.
use crate::{
    Catalog,
    core::{
        BackendCommit, BackendProjection, BackendStateUpdate, BridgeCore, CoreMutation,
        CoreOperation, MethodOperation, StateScope,
    },
    identity_receiver::VerifiedSid1,
};
use anyhow::Context as _;
use base64::Engine as _;
use op_cozo_store::CozoGraphShuttle;
use op_identity::sealed_id::SealedId;
use op_plugins::state_plugins::runtime_documents::{RuntimeDocuments, runtime_documents};
use op_state_store::method_receipt::{MethodExecutionReceipt, UnsupportedBeforeEffect};
use op_state_store::{DuplexStreamDecl, MethodDecl, PluginSchema};
use serde_json::Value;
use std::{
    collections::HashSet,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{Mutex, OwnedMutexGuard};
use uuid::Uuid;

#[path = "runtime_checkpoint.rs"]
mod checkpoint;
pub(crate) use checkpoint::{
    CallCheckpoint, CallClass, CheckpointEvidenceOwner, CheckpointPolicy, CheckpointStage,
    CheckpointTarget, GroundedOutcome,
};

#[path = "runtime_subsidiary.rs"]
pub(crate) mod subsidiary;

#[path = "runtime_guest.rs"]
pub(crate) mod guest;

#[async_trait::async_trait]
pub(crate) trait CallerAuthority: Send + Sync {
    async fn revalidate(&self) -> anyhow::Result<()>;
    /// Reprove the same identity for one operation on a stream that a full
    /// `revalidate` already admitted. Only an authority that can prove its
    /// pinned process is unchanged may do less than the full check.
    async fn revalidate_stream(&self) -> anyhow::Result<()> {
        self.revalidate().await
    }
    /// Host PID and start ticks of the verified identity's container init.
    /// An unbound transport or host peer cannot supply a policy subject.
    fn approval_subject(&self) -> Option<(u32, u64)> {
        None
    }
    /// Only the one-use authority installed by the prepared mounted call
    /// can supply this. Neither SID1 nor an operation identifier is a ticket.
    fn take_desktop(
        &self,
        _caller: &VerifiedCaller,
        _operation: Uuid,
    ) -> Option<crate::runtime_fuse::DesktopBinding> {
        None
    }
    /// Only a completed native-owned refresh may request this transition.
    /// Authorities with additional peer proofs must retain and recheck them.
    async fn refreshed(
        self: Arc<Self>,
        _refresh: &crate::runtime_identity::CredentialRefresh,
    ) -> anyhow::Result<Arc<dyn CallerAuthority>> {
        anyhow::bail!("this caller authority does not admit credential refresh")
    }
}

#[derive(Clone)]
pub(crate) struct VerifiedCaller {
    pub principal_id: String,
    pub session_id: String,
    pub trace_id: String,
    pub session_genesis: String,
    pub sealed_identity: Option<String>,
    pub authority: Arc<dyn CallerAuthority>,
    pub retirement_mount: Option<crate::runtime_fuse::RetirementMount>,
    pub settings_mount: Option<crate::runtime_fuse::SettingsMount>,
    /// Only the mounted TLS carrier may attach its public handshake facts.
    pub tls_connection: Option<(Uuid, _3tched_fs::mounted::NegotiatedTls)>,
    /// Only the mounted browser carrier may attach a proposal decision.
    pub ui_decision: Option<crate::ui_decision::UiDecisionProof>,
    /// Only the mounted carrier may attach a provider attachment step.
    pub provider_attachment: Option<crate::desktop_provider::ProviderProof>,
    /// Set only by the re-admission of one accepted proposal: its ID.
    pub ui_release: Option<String>,
    identity: VerifiedSid1,
    execution: Option<Arc<Execution>>,
    call_path: Vec<(String, String)>,
    checkpoint: Option<Arc<CallCheckpoint>>,
    requires_checkpoint: bool,
    /// Set by the identity MCP endpoint so a tool call is recorded under the
    /// running `chat_sdk.Turn`. Absent for every other caller.
    parent_operation_id: Option<String>,
    /// Present only on mounted chat tools. Correlation fields on other calls
    /// (for example proposal decisions) do not impose a live-turn condition.
    chat_turn: Option<crate::gateway_chat::forma::ToolTurn>,
    /// One mounted link read only. Unlike its parent correlation, this proof
    /// is never inherited by a background caller or a descendant operation.
    shared_link_operation: Option<Uuid>,
    /// Assigned by the internal scheduler to one operation before mounting its call.
    system_graph_refresh_operation: Option<Uuid>,
}

impl VerifiedCaller {
    fn validate_chat_tool(&self, plugin: &str, method: &str, args: &Value) -> Result<(), RuntimeError> {
        if let Some(turn) = &self.chat_turn {
            if !turn.is_current() {
                return Err(RuntimeError::denied("the originating chat turn is no longer active"));
            }
            if plugin == "project" && method == "select_context" {
                return Err(RuntimeError::denied("the user selects the chat mode"));
            }
            if plugin == "identity_sled" && method == "execute_in_owned_container" && !turn.control_plane() {
                return Err(RuntimeError::denied("guest commands require a Developer or control-plane turn"));
            }
            if op_plugins::state_plugins::chat_sdk::requires_semantic_consent(plugin, method, args)
                && crate::chat_stream::turn_consent(turn.operation) != Some(true)
            {
                return Err(RuntimeError::denied("semantic search is off for the originating turn"));
            }
        }
        Ok(())
    }

    pub(crate) async fn shared_link_cancelled(&self) {
        if let Some(turn) = &self.chat_turn {
            crate::chat_stream::cancelled_or_closed(turn.operation).await;
        }
    }

    pub(crate) fn shared_link_is_current(&self) -> bool {
        self.shared_link_operation.is_some()
            && self.chat_turn.as_ref().is_some_and(|turn| turn.is_current())
    }

    pub(crate) fn direct_cms_editorial_decision(&self) -> bool {
        self.direct_user_action()
    }

    pub(crate) fn direct_user_action(&self) -> bool {
        !self.requires_checkpoint && self.checkpoint.is_none() && self.chat_turn.is_none()
            && self.parent_operation_id.is_none() && self.call_path.len() == 1
    }
    /// The nested plugin/method path that produced this request.
    pub(crate) fn call_path(&self) -> &[(String, String)] {
        &self.call_path
    }
    #[cfg(test)]
    pub(crate) fn with_call_path(mut self, call_path: Vec<(String, String)>) -> Self {
        self.call_path = call_path;
        self
    }
    /// The running chat turn this call was made under, if any.
    pub(crate) fn parent_operation_id(&self) -> Option<&str> {
        self.parent_operation_id.as_deref()
    }
    pub(crate) fn new(identity: &VerifiedSid1, authority: Arc<dyn CallerAuthority>) -> Self {
        let claims = identity.claims();
        Self {
            principal_id: claims.principal_id.clone(),
            session_id: claims.session_id.clone(),
            trace_id: claims.trace_id.clone(),
            session_genesis: claims.session_genesis.clone(),
            sealed_identity: None,
            authority,
            retirement_mount: None,
            settings_mount: None,
            tls_connection: None,
            ui_decision: None,
            provider_attachment: None,
            ui_release: None,
            identity: identity.clone(),
            execution: None,
            call_path: Vec::new(),
            checkpoint: None,
            requires_checkpoint: false,
            parent_operation_id: None,
            chat_turn: None,
            shared_link_operation: None,
            system_graph_refresh_operation: None,
        }
    }
    pub(crate) fn claims(&self) -> &SealedId {
        self.identity.claims()
    }

    pub(crate) fn for_system_graph_refresh(&self, operation: Uuid) -> Self {
        let mut caller = self.clone();
        caller.system_graph_refresh_operation = Some(operation);
        caller
    }
    fn desktop_binding(
        &self,
        operation: Uuid,
    ) -> Result<crate::runtime_fuse::DesktopBinding, RuntimeError> {
        self.authority
            .take_desktop(self, operation)
            .ok_or_else(|| RuntimeError::denied("desktop access denied"))
    }
    pub(crate) fn settings_mount(
        &self,
        operation: Uuid,
    ) -> Result<&crate::runtime_fuse::SettingsMount, RuntimeError> {
        self.settings_mount
            .as_ref()
            .filter(|mount| {
                !self.requires_checkpoint
                    && self.checkpoint.is_none()
                    && self.parent_operation_id.is_none()
                    && mount.admits(self, operation)
            })
            .ok_or_else(|| RuntimeError::denied("direct desktop settings mount required"))
    }
    pub(crate) fn private_scope(&self) -> StateScope {
        StateScope::Private {
            principal_id: self.principal_id.clone(),
            session_id: self.session_id.clone(),
        }
    }
    pub(crate) fn attach_checkpoint(
        &mut self,
        checkpoint: Arc<CallCheckpoint>,
    ) -> Result<(), RuntimeError> {
        if self.execution.is_some() {
            return Err(RuntimeError::denied(
                "checkpoint cannot inherit an ancestor execution gate",
            ));
        }
        checkpoint.validate_caller(self)?;
        self.checkpoint = Some(checkpoint);
        self.requires_checkpoint = true;
        Ok(())
    }

    pub(crate) fn require_delegated_checkpoint(&mut self) {
        self.requires_checkpoint = true;
    }

    /// Explicit marker for the paths that must go through the execution
    /// tracker with a trusted checkpoint: model/agent tool calls and chat.
    /// Plain direct calls (door, plugins bus, mounted FUSE) carry no marker.
    pub(crate) fn require_execution_checkpoint(&mut self) {
        self.requires_checkpoint = true;
    }

    pub(crate) fn set_parent_operation_id(&mut self, operation_id: Uuid) {
        self.parent_operation_id = Some(operation_id.to_string());
    }

    pub(crate) fn inherit_execution(&mut self, caller: &Self) {
        self.execution = caller.execution.clone();
        self.call_path = caller.call_path.clone();
    }
    pub(crate) fn for_background(&self) -> Self {
        let mut caller = Self::new(&self.identity, self.authority.clone());
        caller.sealed_identity = self.sealed_identity.clone();
        caller.requires_checkpoint = self.requires_checkpoint;
        caller.parent_operation_id = self.parent_operation_id.clone();
        caller.chat_turn = self.chat_turn.clone();
        caller
    }
}

pub(crate) struct BackendContext<'a> {
    pub runtime: &'a Runtime,
    pub caller: &'a VerifiedCaller,
    pub schema: &'a PluginSchema,
    pub declaration: &'a MethodDecl,
    pub operation_id: Uuid,
    pub operation: &'a MethodOperation,
    pub request_event_id: u64,
    pub request_event_hash: String,
    pub checkpoint: Option<&'a CallCheckpoint>,
    pub checkpoint_target: &'a CheckpointTarget,
    /// The admission decision every provider must consume as is.
    pub resolved: &'a crate::desktop_resources::ResolvedAction,
}

impl BackendContext<'_> {
    /// Resolve a one-use target only after this child has entered Running.
    pub(crate) async fn take_shared_link(&self, index: u8) -> Result<String, RuntimeError> {
        let turn = self.caller.chat_turn.as_ref()
            .filter(|_| self.caller.shared_link_operation == Some(self.operation_id))
            .ok_or_else(|| RuntimeError::denied("a mounted chat link read is required"))?;
        if !crate::identity_mcp::admits_link_read(self.runtime, self.caller, turn).await {
            return Err(RuntimeError::denied("the originating chat is no longer authorized"));
        }
        crate::chat_stream::take_shared_link(turn.operation, index)
            .ok_or_else(|| RuntimeError::denied("no unread link at this index in the current turn"))
    }

    /// A gateway callback enters through its own mounted, tracked operation.
    /// Keep the turn serialized, but let that operation take the native gate.
    /// Rejoin the queue before recording the answer or publishing any state.
    pub(crate) async fn wait_for_chat_gateway<T>(
        &self,
        exchange: impl Future<Output = T>,
    ) -> Result<T, RuntimeError> {
        use op_plugins::state_plugins::chat_sdk;
        if !matches!(self.caller.call_path.as_slice(), [(plugin, method)]
            if plugin == chat_sdk::PLUGIN_NAME && method == chat_sdk::TURN_METHOD)
        {
            return Err(RuntimeError::denied("gateway wait requires a root chat turn"));
        }
        self.await_mounted_callback(exchange).await
    }

    /// Only top-level SDK turns can yield to a mounted rendering operation.
    /// A nested SDK invocation must not unlock an unrelated root's gate.
    pub(crate) async fn canvas_call(&self, plugin: &str, method: &str, args: Value) -> Result<RuntimeResult, RuntimeError> {
        use op_plugins::state_plugins::{ai_sdk, chat_sdk};
        let search = matches!((plugin, method), ("cognitive", "search" | "search_outcome"));
        let record = (plugin, method) == ("agents", "record_chat_turn");
        if !search && !record && !matches!((plugin, method),
            ("json_render", "get_generator_context" | "list_catalog" | "list_candidates" | "get_catalog_entry" | "get_candidate" | "save_candidate" | "promote_candidate")
            | ("cognitive", "code_search") | ("jev", "judge") | ("agents", "submit_request")) {
            return Err(RuntimeError::denied("unsupported canvas operation"));
        }
        let (mut actor, agent) = match self.caller.call_path.as_slice() {
            [(p, m)] if p == chat_sdk::PLUGIN_NAME && m == chat_sdk::TURN_METHOD => {
                let consent = crate::chat_stream::turn_consent(self.operation_id)
                    .ok_or_else(|| RuntimeError::denied("inactive canvas turn"))?;
                if !consent && (search || chat_sdk::requires_semantic_consent(plugin, method, &args)) {
                    return Err(RuntimeError::denied("search consent absent"));
                }
                if search || record {
                    if (record || method == "search_outcome")
                        && !crate::chat_stream::turn_recordable(self.operation_id)
                    {
                        return Err(RuntimeError::denied("turn does not allow recording"));
                    }
                    if record && args["operation_id"] != self.operation_id.to_string() {
                        return Err(RuntimeError::denied("planner record belongs to another turn"));
                    }
                    // Turn-private search and measurements stay on the requester's mount.
                    (self.caller.for_background(), None)
                } else {
                    let alias = crate::chat_stream::turn_agent(self.operation_id)
                        .ok_or_else(|| RuntimeError::denied("canvas agent is not bound"))?;
                    let actor = crate::identity_mcp::canvas_actor(self.runtime, &alias, self.caller).await
                        .ok_or_else(|| RuntimeError::denied("canvas requester changed"))?;
                    (actor, Some(alias))
                }
            }
            [(p, _)] if p == ai_sdk::PLUGIN_NAME && !search && !record && !chat_sdk::requires_semantic_consent(plugin, method, &args) => (self.caller.for_background(), None),
            _ => return Err(RuntimeError::denied("canvas call requires a root SDK turn")),
        };
        actor.set_parent_operation_id(self.operation_id);
        let operation = Uuid::new_v4();
        let args = self.runtime.declared_arguments(plugin, method, args);
        let target = self.runtime.checkpoint_target(&actor, plugin, method, &args, operation)?;
        let checkpoint = checkpoint::canvas_checkpoint(self, &actor, agent, target);
        let completed = self.await_mounted_callback(self.runtime.invoke_fuse_with_checkpoint(
            &actor, plugin, method, args, operation, checkpoint,
        )).await??;
        if self.runtime.grounded_outcome(&completed).await? != GroundedOutcome::Succeeded {
            return Err(RuntimeError::review("canvas result not grounded").at_operation(operation));
        }
        Ok(completed)
    }

    pub(crate) async fn await_mounted_callback<T>(&self, exchange: impl Future<Output = T>) -> Result<T, RuntimeError> {
        let execution = self.caller.execution.as_ref()
            .ok_or_else(|| RuntimeError::denied("chat turn lacks admitted execution"))?;
        let lock = || execution.guard.lock()
            .map_err(|_| RuntimeError::unknown(anyhow::anyhow!("execution gate poisoned")));
        let guard = lock()?.take()
            .ok_or_else(|| RuntimeError::denied("chat turn lost execution ownership"))?;
        // This is a temporary wait, not terminal release to a delegate.
        drop(guard);
        let result = exchange.await;
        let guard = self.runtime.inner.execution.gate.clone().lock_owned().await;
        *lock()? = Some(guard);
        Ok(result)
    }

    /// Only a top-level observer can end its own exclusive interval. A nested
    /// read returns the available page so its parent keeps the execution gate.
    pub(crate) fn release_for_livelog_wait(&self) -> Result<bool, RuntimeError> {
        if self.caller.call_path.len() != 1
            || self.caller.call_path[0].0 != "livelog"
            || self.caller.call_path[0].1 != "follow"
        {
            return Ok(false);
        }
        let execution = self.caller.execution.as_ref()
            .ok_or_else(|| RuntimeError::denied("livelog follow lacks admitted execution"))?;
        let mut gate = execution.guard.lock()
            .map_err(|_| RuntimeError::unknown(anyhow::anyhow!("execution gate poisoned")))?;
        drop(gate.take());
        execution.release.released.store(true, Ordering::Release);
        execution.release.changed.notify_waiters();
        Ok(true)
    }
}

pub(crate) struct BackendOutcome {
    pub result: Value,
    pub state: BackendStateUpdate,
    pub scope: StateScope,
    pub additional: Vec<BackendProjection>,
    /// Native observation/selection ownership extends through publication.
    pub guard: Option<Box<dyn Send + Sync>>,
}

pub(crate) struct RuntimeResult {
    pub result: Value,
    pub receipt: MethodExecutionReceipt,
    pub effective_hash: String,
    /// Verified disclosure authority, with no execution gate or inherited path.
    pub disclosure_caller: VerifiedCaller,
    checkpoint_target: CheckpointTarget,
    /// Ledger line written by the tracker's ReceiptCompleted commit (one action).
    sled_entry: Option<crate::runtime_sled_ledger::SledEntry>,
}

/// One admitted root retains the gate until all of its nested native work ends.
/// The dispatch log prevents an outer refusal from erasing a nested effect.
struct Execution {
    guard: StdMutex<Option<OwnedMutexGuard<()>>>,
    release: Arc<RootReleaseState>,
    dispatched: StdMutex<Vec<Uuid>>,
}

struct RootReleaseState {
    released: AtomicBool,
    changed: tokio::sync::Notify,
}

/// Correlation with ancestor completion, deliberately not an execution lease.
#[derive(Clone)]
pub(crate) struct RootRelease {
    state: Arc<RootReleaseState>,
}

impl RootRelease {
    pub(crate) async fn wait(&self) {
        loop {
            let notified = self.state.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.state.released.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for Execution {
    fn drop(&mut self) {
        // The next caller must observe a genuinely released effect gate.
        drop(
            self.guard
                .get_mut()
                .expect("execution gate poisoned")
                .take(),
        );
        self.release.released.store(true, Ordering::Release);
        self.release.changed.notify_waiters();
    }
}

impl Execution {
    /// End this root's exclusive effect interval before a separately admitted
    /// executor operation. The original attempt/receipt owner remains alive,
    /// but it can no longer dispatch native effects directly.
    fn release_for_delegation(&self, child_operation_id: Uuid) -> Result<(), RuntimeError> {
        let mut guard = self
            .guard
            .lock()
            .map_err(|_| RuntimeError::unknown(anyhow::anyhow!("execution gate poisoned")))?;
        let mut dispatched = self.dispatched.lock().map_err(|_| {
            RuntimeError::unknown(anyhow::anyhow!("execution dispatch log poisoned"))
        })?;
        if !dispatched.contains(&child_operation_id) {
            dispatched.push(child_operation_id);
        }
        if guard.take().is_some() {
            self.release.released.store(true, Ordering::Release);
            self.release.changed.notify_waiters();
        }
        Ok(())
    }

    fn dispatch(&self, operation_id: Uuid, nested: bool) -> Result<usize, RuntimeError> {
        let guard = self
            .guard
            .lock()
            .map_err(|_| RuntimeError::unknown(anyhow::anyhow!("execution gate poisoned")))?;
        if guard.is_none() {
            return Err(RuntimeError::denied(
                "released requestor root cannot dispatch another native effect",
            ));
        }
        let mut dispatched = self
            .dispatched
            .lock()
            .expect("execution dispatch log poisoned");
        if nested {
            dispatched.push(operation_id);
        }
        let count = dispatched.len();
        drop(guard);
        Ok(count)
    }

    fn nested_after(&self, index: usize) -> Vec<Uuid> {
        self.dispatched
            .lock()
            .expect("execution dispatch log poisoned")[index..]
            .to_vec()
    }
}

#[derive(Default)]
struct ExecutionAdmission {
    closed: AtomicBool,
    chat: Mutex<()>,
    gate: Arc<Mutex<()>>,
}

impl ExecutionAdmission {
    fn require_open(&self) -> Result<(), RuntimeError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(RuntimeError::denied(
                "runtime is stopping; new operations are not admitted",
            ));
        }
        Ok(())
    }

    async fn admit(&self) -> Result<Arc<Execution>, RuntimeError> {
        self.require_open()?;
        let guard = self.gate.clone().lock_owned().await;
        self.require_open()?;
        Ok(Arc::new(Execution {
            guard: StdMutex::new(Some(guard)),
            dispatched: StdMutex::new(Vec::new()),
            release: Arc::new(RootReleaseState {
                released: AtomicBool::new(false),
                changed: tokio::sync::Notify::new(),
            }),
        }))
    }

    fn begin_shutdown(&self) {
        self.closed.store(true, Ordering::Release);
    }

    async fn drain(&self) {
        let _chat = self.chat.lock().await;
        let _guard = self.gate.lock().await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ErrorKind {
    Denied,
    Cancelled,
    NeedsReview,
    Unsupported,
    BeforeEffect,
    FailedBeforeEffect,
    Backend,
    Unknown,
    /// Not executed: a disruptive action now waits for a human decision.
    PendingConfirmation,
}

pub(crate) struct RuntimeError {
    kind: ErrorKind,
    message: String,
    operation_id: Option<String>,
    related_operation_ids: Vec<String>,
    observed: Option<(BackendStateUpdate, StateScope)>,
    additional: Vec<BackendProjection>,
    guard: Option<Box<dyn Send + Sync>>,
    // Native errors may contain provider credentials or private query values.
    // Never expose their source chain through a transport error formatter.
    _cause: Option<anyhow::Error>,
}
impl RuntimeError {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            operation_id: None,
            related_operation_ids: Vec::new(),
            observed: None,
            additional: Vec::new(),
            guard: None,
            _cause: None,
        }
    }
    /// The user-safe message, for callers that prefix it.
    pub(crate) fn message(&self) -> &str {
        &self.message
    }
    pub(crate) fn denied(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Denied, message)
    }
    pub(crate) fn cancelled(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Cancelled, message)
    }
    /// Overlapping native work, refused at entry before the execution queue.
    pub(crate) fn busy() -> Self {
        Self::new(ErrorKind::BeforeEffect, "busy")
    }
    /// No attached desktop provider can take this native work now.
    pub(crate) fn desktop_unavailable() -> Self {
        Self::new(ErrorKind::BeforeEffect, "desktop_unavailable")
    }
    pub(crate) fn review(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NeedsReview, message)
    }
    /// The interaction ends as pending with a reference to the private
    /// proposal, never a decision token or a completed effect.
    pub(crate) fn confirmation_pending(proposal_id: &str) -> Self {
        Self::new(
            ErrorKind::PendingConfirmation,
            format!("confirmation_pending proposal_id={proposal_id}"),
        )
    }
    pub(crate) fn is_pending_confirmation(&self) -> bool {
        self.kind == ErrorKind::PendingConfirmation
    }

    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unsupported, message)
    }
    pub(crate) fn unsupported_before_effect(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::BeforeEffect, message)
    }
    pub(crate) fn backend(error: anyhow::Error) -> Self {
        match error.downcast::<Self>() {
            Ok(error) => error,
            Err(error) => {
                let mut result = Self::new(ErrorKind::Backend, "native backend operation failed");
                result._cause = Some(error);
                result
            }
        }
    }
    pub(crate) fn before_effect(error: anyhow::Error) -> Self {
        // A nested runtime error is already attributed; wrapping it cannot
        // turn its child proof into proof about the outer operation.
        match error.downcast::<Self>() {
            Ok(error) => error,
            Err(error) => {
                let mut result = Self::new(
                    ErrorKind::BeforeEffect,
                    "native operation refused before effect",
                );
                result._cause = Some(error);
                result
            }
        }
    }
    /// For a native owner's read-only preflight: every refusal there precedes
    /// any write, so a denial is a refusal before effect, not an unknown
    /// outcome. An error that carries nested or observed evidence keeps its
    /// kind; only the owner's own refusal is reclassified.
    pub(crate) fn refused_before_effect(mut self) -> Self {
        let own = self.related_operation_ids.is_empty()
            && self.observed.is_none()
            && self.additional.is_empty();
        if own
            && matches!(
                self.kind,
                ErrorKind::Denied | ErrorKind::Unsupported | ErrorKind::BeforeEffect
            )
        {
            self.kind = ErrorKind::BeforeEffect;
        }
        self
    }
    pub(crate) fn unknown(error: anyhow::Error) -> Self {
        let mut result = match error.downcast::<Self>() {
            Ok(error) => error,
            Err(error) => {
                let mut result = Self::new(ErrorKind::Unknown, "method_outcome_unknown");
                result._cause = Some(error);
                result
            }
        };
        result.kind = ErrorKind::Unknown;
        result.message = "method_outcome_unknown".into();
        result
    }
    pub(crate) fn is_denied(&self) -> bool {
        self.kind == ErrorKind::Denied
    }
    pub(crate) fn is_cancelled(&self) -> bool {
        self.kind == ErrorKind::Cancelled
    }
    pub(crate) fn is_review(&self) -> bool {
        self.kind == ErrorKind::NeedsReview
    }

    pub(crate) fn is_unsupported(&self) -> bool {
        self.kind == ErrorKind::Unsupported
    }
    pub(crate) fn outcome_unknown(&self) -> bool {
        self.kind == ErrorKind::Unknown
    }
    pub(crate) fn failed_before_effect(&self) -> bool {
        self.kind == ErrorKind::FailedBeforeEffect
    }
    pub(crate) fn related_operation_ids(&self) -> &[String] {
        &self.related_operation_ids
    }
    pub(crate) fn with_state(mut self, state: BackendStateUpdate, scope: StateScope) -> Self {
        self.observed = Some((state, scope));
        self
    }
    pub(crate) fn with_additional(mut self, additional: Vec<BackendProjection>) -> Self {
        self.additional = additional;
        self
    }
    pub(crate) fn with_guard(mut self, guard: Box<dyn Send + Sync>) -> Self {
        self.guard = Some(guard);
        self
    }
    /// Nothing the wrapper recorded can stand for an effect: no nested dispatch,
    /// no observation, no additional projection, no second operation.
    fn no_effect_evidence(&self, operation_id: Uuid, nested_dispatch: bool) -> bool {
        !nested_dispatch
            && self.observed.is_none()
            && self.additional.is_empty()
            && self.related_operation_ids.is_empty()
            && self
                .operation_id
                .as_deref()
                .is_none_or(|id| Uuid::parse_str(id).is_ok_and(|id| id == operation_id))
    }
    fn proves_before_effect(&self, operation_id: Uuid, nested_dispatch: bool) -> bool {
        self.kind == ErrorKind::BeforeEffect && self.no_effect_evidence(operation_id, nested_dispatch)
    }
    pub(crate) fn at_operation(mut self, operation_id: Uuid) -> Self {
        let id = operation_id.to_string();
        if let Some(previous) = self.operation_id.replace(id.clone()) {
            if previous != id && !self.related_operation_ids.contains(&previous) {
                self.related_operation_ids.push(previous);
            }
        }
        self
    }
    fn with_nested_operations(mut self, nested: Vec<Uuid>) -> Self {
        for id in nested {
            let id = id.to_string();
            if self.operation_id.as_ref() != Some(&id) && !self.related_operation_ids.contains(&id)
            {
                self.related_operation_ids.push(id);
            }
        }
        self
    }
}
impl std::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)?;
        if let Some(id) = &self.operation_id {
            write!(f, "; operation_id={id}")?;
        }
        for id in &self.related_operation_ids {
            write!(f, "; related_operation_id={id}")?;
        }
        Ok(())
    }
}
impl std::fmt::Debug for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeError")
            .field("kind", &self.kind)
            .field("operation_id", &self.operation_id)
            .finish()
    }
}
impl std::error::Error for RuntimeError {}
impl From<anyhow::Error> for RuntimeError {
    fn from(error: anyhow::Error) -> Self {
        match error.downcast::<RuntimeError>() {
            Ok(error) => error,
            Err(error) => Self::backend(error),
        }
    }
}
macro_rules! backend_error {
    ($($ty:ty),+ $(,)?) => { $(impl From<$ty> for RuntimeError {
        fn from(error: $ty) -> Self { Self::backend(error.into()) }
    })+ };
}
backend_error!(
    serde_json::Error,
    simd_json::Error,
    tokio::task::JoinError,
    op_cozo_store::CozoError
);

struct RuntimeInner {
    core: BridgeCore,
    catalog_dir: PathBuf,
    picker_read_denial_reported: AtomicBool,
    execution: ExecutionAdmission,
    tracker: op_execution_tracker::ExecutionTracker,
    documents: Arc<RuntimeDocuments>,
    identity_store: Arc<CozoGraphShuttle>,
    chat: crate::runtime_chat::ChatRuntime,
    sessions: crate::chat_end::Sessions,
    workspace: crate::runtime_workspace::WorkspaceRuntime,
    cognitive: crate::runtime_cognitive::CognitiveBackend,
    subsidiary: subsidiary::Stores,
    network: crate::runtime_network::NetworkRuntime,
    desktop: Option<Arc<crate::desktop_capacity::Capacity>>,
    elevation: crate::task_elevation::TaskElevation,
    fuse_calls: Arc<crate::runtime_fuse::FuseCalls>,
}

#[derive(Clone)]
pub(crate) struct Runtime {
    inner: Arc<RuntimeInner>,
}

impl Runtime {
    pub(crate) async fn open(
        catalog: Catalog,
        catalog_dir: PathBuf,
        database_path: PathBuf,
    ) -> anyhow::Result<Self> {
        let documents = runtime_documents().await?;
        let identity_path = std::env::var_os("IDENTITY_SLED_COZO_DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| "/var/lib/op-dbus/identity-cozo".into());
        let identity_store = Arc::new(
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                anyhow::ensure!(
                    identity_path.is_dir(),
                    "configured durable identity owner is absent"
                );
                Ok(CozoGraphShuttle::new_persistent_private(identity_path)?)
            })
            .await??,
        );
        identity_store.ensure_distinct_from(&documents.shared_store())?;
        let adopting = identity_store.clone();
        if tokio::task::spawn_blocking(move || {
            crate::runtime_identity_owner::adopt_issued_identity_at_startup(&adopting)
        })
        .await?
        .context("adopt the decoy-issued own identity")?
        {
            tracing::info!("committed the decoy-issued identity; this container owns it");
        }
        let adopted = crate::runtime_identity_owner::adopt_identity_volumes(identity_store.clone())
            .await
            .context("adopt identity sled volumes")?;
        if adopted > 0 {
            tracing::info!(adopted, "indexed identity sled volumes");
        }
        crate::runtime_identity::recover_startup(identity_store.clone(), catalog_dir.clone())
            .await?;
        let core = BridgeCore::open(catalog, database_path)?;
        crate::runtime_snowball_identity::install(&core, identity_store.clone())?;
        // Only an explicit initialization reads the durable head (the newest
        // public journal event); normal starts skip the scan entirely.
        let head = if std::env::var("OP_LOCAL_HUMAN_INITIALIZE_SESSION")
            .is_ok_and(|v| !v.trim().is_empty())
        {
            let tip = core.at_event_id();
            if tip == 0 {
                None
            } else {
                core.journal_events(&crate::core::StateScope::Public, tip, tip)?
                    .into_iter()
                    .next()
                    .map(|event| (event.event_hash, event.timestamp.seconds))
            }
        } else {
            None
        };
        let initializing = identity_store.clone();
        let initialize_dir = catalog_dir.clone();
        if tokio::task::spawn_blocking(move || {
            crate::runtime_identity_owner::initialize_configured_local_human_at_startup(
                &initializing,
                &initialize_dir,
                head,
            )
        })
        .await?
        .context("initialize the configured host human")?
        {
            tracing::info!("initialized the configured host human identity");
            crate::runtime_identity::recover_startup(identity_store.clone(), catalog_dir.clone())
                .await?;
        }
        let workspace =
            crate::runtime_workspace::WorkspaceRuntime::open(core.catalog(), &catalog_dir).await?;
        let chat = crate::runtime_chat::ChatRuntime::open().await?;
        chat.ensure_distinct_from(&identity_store)?;
        chat.ensure_distinct_from(&documents.shared_store())?;
        let cognitive = crate::runtime_cognitive::CognitiveBackend::new(
            identity_store.clone(),
            documents.clone(),
        );
        let network = crate::runtime_network::NetworkRuntime::new(documents.clone());
        // Never start accepting viewers with empty accounting after a crash.
        // An unavailable optional desktop must not prevent chat from starting.
        let (desktop, desktop_recovery) = if core
            .catalog()
            .plugin(op_plugins::state_plugins::browser_desktop::PLUGIN_NAME)
            .is_some()
        {
            let store = identity_store.clone();
            match tokio::task::spawn_blocking(move || {
                crate::desktop_capacity::Capacity::recover(&store)
            })
            .await
            {
                Ok(Ok((capacity, outstanding))) => {
                    let counts = capacity.counters();
                    tracing::info!(
                        residents = counts.residents,
                        starts = counts.starts,
                        viewers = counts.viewers,
                        refused = ?counts.refused,
                        "desktop charges recovered"
                    );
                    (Some(capacity), outstanding)
                }
                _ => {
                    tracing::warn!("desktop admission disabled: policy or accounting unavailable");
                    (None, Vec::new())
                }
            }
        } else {
            (None, Vec::new())
        };
        let runtime = Self {
            inner: Arc::new(RuntimeInner {
                core,
                catalog_dir,
                picker_read_denial_reported: AtomicBool::new(false),
                execution: ExecutionAdmission::default(),
                tracker: op_execution_tracker::ExecutionTracker::new(
                    BridgeCore::MAX_ACTIVE_EXECUTION_RECORDS,
                ),
                documents,
                identity_store,
                chat,
                sessions: Default::default(),
                workspace,
                cognitive,
                subsidiary: Default::default(),
                network,
                desktop,
                elevation: crate::task_elevation::TaskElevation::default(),
                fuse_calls: Arc::new(crate::runtime_fuse::FuseCalls::new()),
            }),
        };
        // Recover the durable kernel lifetime for each outstanding charge.
        if !desktop_recovery.is_empty() {
            let runtime = runtime.clone();
            tokio::spawn(async move {
                for owner in desktop_recovery {
                    if let Err(error) = crate::runtime_desktop::reconcile_init(&runtime, owner, None).await {
                        tracing::warn!(%error, "desktop charge retained during startup reconciliation");
                    }
                }
            });
        }
        if crate::runtime_identity_owner::recover_native_root_upgrade_at_startup(&runtime)
            .await
            .context("recover configured self native-root upgrade")?
        {
            tracing::info!("recovered configured self native-root upgrade");
        }
        crate::chat_end::recover(&runtime)
            .await
            .context("recover pending session ledgers")?;
        Ok(runtime)
    }
    pub(crate) fn core(&self) -> &BridgeCore {
        &self.inner.core
    }
    pub(crate) fn tracker(&self) -> &op_execution_tracker::ExecutionTracker {
        &self.inner.tracker
    }
    pub(crate) fn fuse_calls(&self) -> &Arc<crate::runtime_fuse::FuseCalls> {
        &self.inner.fuse_calls
    }

    /// New operations cross an actual kernel FUSE descriptor. The callback owns
    /// mandatory checkpoints; private completion never substitutes for FD success.
    pub(crate) async fn invoke_fuse_with_checkpoint(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
        arguments: Value,
        operation_id: Uuid,
        checkpoint: CallCheckpoint,
    ) -> Result<RuntimeResult, RuntimeError> {
        if caller.execution.is_some() {
            return Err(
                RuntimeError::denied("new FUSE operation requires released ancestor root")
                    .at_operation(operation_id),
            );
        }
        let arguments = self.declared_arguments(plugin, method, arguments);
        caller
            .authority
            .revalidate()
            .await
            .map_err(RuntimeError::from)?;
        let mut caller = caller.for_background();
        caller.attach_checkpoint(Arc::new(checkpoint))?;
        let context = self.execution_context(&caller, plugin, method, operation_id)?;
        let target = match self.checkpoint_target(&caller, plugin, method, &arguments, operation_id)
        {
            Ok(target) => target,
            Err(error) => {
                if self.pinned_method(plugin, method).is_ok() {
                    self.tracker().reserve(context.clone()).await?;
                    self.checkpoint_rejection(&context, plugin, method).await?;
                }
                return Err(error.at_operation(operation_id));
            }
        };
        match crate::runtime_fuse::invoke_bound(self, &caller, target.clone(), arguments).await {
            Ok(completed) => {
                self.revalidate_result(&completed, plugin, method).await?;
                Ok(completed)
            }
            Err(failure) if failure.before_dispatch => Err(RuntimeError::denied(
                "executor identity mount did not start the delegated call",
            )
            .at_operation(operation_id)),
            // Dispatch may have started: outcome_unknown, never resubmit.
            Err(failure) => Err(failure.error),
        }
    }

    /// One already-authenticated infrastructure operation through the exact
    /// caller container's mounted 3tchedFS descriptor. This accepts no target
    /// identity and does not create a direct-call fallback around FUSE.
    pub(crate) async fn invoke_container_bound(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
        arguments: Value,
        operation_id: Uuid,
    ) -> Result<RuntimeResult, RuntimeError> {
        if caller.execution.is_some() {
            return Err(RuntimeError::denied(
                "container-bound call requires a released execution root",
            )
            .at_operation(operation_id));
        }
        let arguments = self.declared_arguments(plugin, method, arguments);
        caller
            .authority
            .revalidate()
            .await
            .map_err(RuntimeError::from)?;
        let target = self.checkpoint_target(caller, plugin, method, &arguments, operation_id)?;
        match crate::runtime_fuse::invoke_bound(self, caller, target, arguments).await {
            Ok(completed) => {
                self.revalidate_result(&completed, plugin, method).await?;
                Ok(completed)
            }
            Err(failure) if failure.before_dispatch => Err(RuntimeError::denied(
                "container-bound mounted call did not start",
            )
            .at_operation(operation_id)),
            Err(failure) => Err(failure.error),
        }
    }

    /// One tool call through the identity's own mount. The new operation's
    /// parent is the running chat turn. A mount that never reached its
    /// callback is a before-effect refusal. A callback that started and did
    /// not return a receipt is an unknown outcome and is not retried.
    pub(crate) async fn call_mounted(
        &self,
        mut caller: VerifiedCaller,
        plugin: &str,
        method: &str,
        arguments: Value,
        turn: crate::gateway_chat::forma::ToolTurn,
    ) -> Result<RuntimeResult, RuntimeError> {
        caller.parent_operation_id = Some(turn.operation.to_string());
        caller.chat_turn = Some(turn);
        let operation_id = Uuid::new_v4();
        use op_plugins::state_plugins::chat_sdk;
        if plugin == chat_sdk::PLUGIN_NAME && method == chat_sdk::READ_SHARED_LINK_METHOD {
            caller.shared_link_operation = Some(operation_id);
        }
        let arguments = self.declared_arguments(plugin, method, arguments);
        let arguments =
            crate::runtime_chat::with_picker_model(self, &caller, plugin, method, arguments).await;
        caller
            .authority
            .revalidate()
            .await
            .map_err(RuntimeError::from)?;
        let target = self.checkpoint_target(&caller, plugin, method, &arguments, operation_id)?;
        match crate::runtime_fuse::invoke_bound(self, &caller, target, arguments).await {
            Ok(completed) => {
                self.revalidate_result(&completed, plugin, method).await?;
                Ok(completed)
            }
            Err(failure) if failure.before_dispatch => {
                Err(RuntimeError::denied("mounted call did not start").at_operation(operation_id))
            }
            Err(failure) => Err(failure.error),
        }
    }

    pub(crate) fn root_release(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<RootRelease, RuntimeError> {
        let execution = caller
            .execution
            .as_ref()
            .ok_or_else(|| RuntimeError::denied("ancestor root execution is absent"))?;
        Ok(RootRelease {
            state: execution.release.clone(),
        })
    }

    /// Release the current root only for a separately receipted delegated
    /// operation. Callers must finish all direct native effects first.
    pub(crate) fn release_ancestor_root_for_delegation(
        &self,
        caller: &VerifiedCaller,
        child_operation_id: Uuid,
    ) -> Result<RootRelease, RuntimeError> {
        let execution = caller
            .execution
            .as_ref()
            .ok_or_else(|| RuntimeError::denied("ancestor root execution is absent"))?;
        execution.release_for_delegation(child_operation_id)?;
        Ok(RootRelease {
            state: execution.release.clone(),
        })
    }
    pub(crate) fn catalog(&self) -> &Catalog {
        self.core().catalog()
    }
    pub(crate) fn catalog_dir(&self) -> &Path {
        &self.inner.catalog_dir
    }
    pub(crate) fn documents(&self) -> &Arc<RuntimeDocuments> {
        &self.inner.documents
    }
    pub(crate) fn identity_store(&self) -> &Arc<CozoGraphShuttle> {
        &self.inner.identity_store
    }
    pub(crate) fn workspace(&self) -> &crate::runtime_workspace::WorkspaceRuntime {
        &self.inner.workspace
    }
    pub(crate) fn chat(&self) -> &crate::runtime_chat::ChatRuntime {
        &self.inner.chat
    }
    pub(crate) fn sessions(&self) -> &crate::chat_end::Sessions {
        &self.inner.sessions
    }
    pub(crate) fn network(&self) -> &crate::runtime_network::NetworkRuntime {
        &self.inner.network
    }
    pub(crate) fn desktop(&self) -> Option<&Arc<crate::desktop_capacity::Capacity>> {
        self.inner.desktop.as_ref()
    }
    pub(crate) fn cognitive(&self) -> &crate::runtime_cognitive::CognitiveBackend {
        &self.inner.cognitive
    }
    pub(crate) fn subsidiary_stores(&self) -> &subsidiary::Stores {
        &self.inner.subsidiary
    }
    pub(crate) fn task_elevation(&self) -> &crate::task_elevation::TaskElevation {
        &self.inner.elevation
    }
    /// Close root admission synchronously; inherited executions remain valid.
    pub(crate) fn begin_shutdown(&self) {
        self.inner.execution.begin_shutdown();
        self.workspace().close_and_drain();
        if let Some(capacity) = self.desktop() {
            capacity.shutdown();
        }
    }

    /// Wait for admitted native roots and their nested calls without aborting them.
    pub(crate) async fn drain_admitted(&self) {
        self.inner.execution.drain().await;
        self.workspace().drain_admitted().await;
    }

    /// A committed effect is never recast as a before-effect refusal when its
    /// original caller loses the exact sealed capability before disclosure.
    pub(crate) async fn revalidate_result(
        &self,
        result: &RuntimeResult,
        plugin: &str,
        method: &str,
    ) -> Result<(), RuntimeError> {
        let operation_id = Uuid::parse_str(&result.receipt.operation_id)
            .map_err(|error| RuntimeError::unknown(error.into()))?;
        result
            .receipt
            .validate_attribution(plugin, method)
            .map_err(|error| RuntimeError::unknown(error).at_operation(operation_id))?;
        self.authorize_nested(&result.disclosure_caller, plugin, method)
            .await
            .map_err(|error| RuntimeError::unknown(error.into()).at_operation(operation_id))?;
        let Some(checkpoint) = result.disclosure_caller.checkpoint.as_ref() else {
            if result.disclosure_caller.requires_checkpoint {
                return Err(RuntimeError::unknown(anyhow::anyhow!(
                    "disclosure policy binding unavailable"
                ))
                .at_operation(operation_id));
            }
            // Plain direct call: the current exact grant above is the disclosure gate.
            return Ok(());
        };
        let stage = if matches!(&checkpoint.class, CallClass::AgentFinal) {
            CheckpointStage::AgentFinal
        } else {
            CheckpointStage::Postflight
        };
        checkpoint
            .owner
            .revalidate_binding(
                self,
                &result.disclosure_caller,
                &result.checkpoint_target,
                stage,
            )
            .await
            .map_err(|error| RuntimeError::unknown(error.into()).at_operation(operation_id))
    }

    pub(crate) async fn identity_wire(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<Vec<u8>, RuntimeError> {
        caller
            .authority
            .revalidate()
            .await
            .map_err(|_| RuntimeError::denied("identity authority is no longer valid"))?;
        crate::identity_receiver::authored_transport_wire(&caller.identity)
            .await
            .map_err(|_| RuntimeError::denied("authored identity credential is unavailable"))
    }
    pub(crate) async fn current_grants(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<HashSet<String>, RuntimeError> {
        Ok(self.current_effective_grants(caller).await?.0.capabilities)
    }
    /// The caller's capability strings and exact resource rows, both resolved
    /// from one ready grant generation, with that generation's digest so a
    /// later boundary can tell whether the document it admitted changed.
    pub(crate) async fn current_effective_grants(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<(crate::grant_document::EffectiveGrants, [u8; 32]), RuntimeError> {
        caller
            .authority
            .revalidate()
            .await
            .map_err(|_| RuntimeError::denied("identity authority is no longer valid"))?;
        let principal = caller.principal_id.clone();
        tokio::task::spawn_blocking(move || {
            let snapshot = crate::admission::current_grant_snapshot()?;
            Ok((
                crate::grant_document::effective_grants_for_principal(
                    &snapshot.document,
                    &principal,
                ),
                snapshot.generation,
            ))
        })
        .await
        .map_err(RuntimeError::from)?
    }
    pub(crate) async fn require_capability(
        &self,
        caller: &VerifiedCaller,
        capability: &str,
    ) -> Result<(), RuntimeError> {
        if capability.is_empty() || !self.current_grants(caller).await?.contains(capability) {
            return Err(RuntimeError::denied(
                "current exact-principal capability is required",
            ));
        }
        Ok(())
    }
    /// Resolve one method's typed schema from the plugin's sealed method
    /// index. Only the manifest and the per-blob index are read; the blob is
    /// opened only by callers that need the plugin schema itself
    /// (`pinned_method_document`).
    pub(crate) fn pinned_method(
        &self,
        plugin: &str,
        method: &str,
    ) -> Result<
        (
            crate::sealed_schema_reader::ManifestPinnedMethod,
            MethodDecl,
        ),
        RuntimeError,
    > {
        let pinned = crate::sealed_schema_reader::read_manifest_pinned_method(
            self.catalog_dir(),
            plugin,
            method,
        )?
        .ok_or_else(|| RuntimeError::unsupported("method is absent from the sealed plugin"))?;
        let expected = self
            .catalog()
            .plugin(plugin)
            .ok_or_else(|| RuntimeError::denied("plugin is absent from the runtime catalog"))?;
        if expected.schema_hash != pinned.schema_hash {
            return Err(RuntimeError::denied(
                "sealed plugin changed; reopen the runtime",
            ));
        }
        let required = pinned.declaration.required_capability.clone();
        let declaration = crate::method_contract_admission::admit_indexed_method(
            &pinned,
            plugin,
            method,
            required.as_deref(),
        )?;
        Ok((pinned, declaration))
    }

    /// The full-document form for callers that need plugin-level schema
    /// (purpose, capabilities) alongside the admitted method.
    pub(crate) fn pinned_method_document(
        &self,
        plugin: &str,
        method: &str,
    ) -> Result<
        (
            crate::sealed_schema_reader::ManifestPinnedSchemaDocument,
            MethodDecl,
        ),
        RuntimeError,
    > {
        let pinned = crate::sealed_schema_reader::read_manifest_pinned_schema_document(
            self.catalog_dir(),
            plugin,
        )?;
        let expected = self
            .catalog()
            .plugin(plugin)
            .ok_or_else(|| RuntimeError::denied("plugin is absent from the runtime catalog"))?;
        if expected.schema_hash != pinned.schema_hash {
            return Err(RuntimeError::denied(
                "sealed plugin changed; reopen the runtime",
            ));
        }
        let required = pinned
            .schema
            .methods
            .get(method)
            .ok_or_else(|| RuntimeError::unsupported("method is absent from the sealed plugin"))?
            .required_capability
            .as_deref();
        let declaration = crate::method_contract_admission::admit_pinned_compiled_method(
            &pinned, plugin, method, required,
        )?;
        Ok((pinned, declaration))
    }

    /// Read one duplex declaration only from the manifest-pinned sealed blob.
    /// Unlike a method, a carrier has no generated RPC contract: exact field
    /// equality at the FUSE boundary is its complete compiled admission shape.
    pub(crate) fn pinned_duplex_stream(
        &self,
        plugin: &str,
        stream: &str,
    ) -> Result<
        (
            crate::sealed_schema_reader::ManifestPinnedSchemaDocument,
            DuplexStreamDecl,
        ),
        RuntimeError,
    > {
        let pinned = crate::sealed_schema_reader::read_manifest_pinned_schema_document(
            self.catalog_dir(),
            plugin,
        )?;
        let expected = self
            .catalog()
            .plugin(plugin)
            .ok_or_else(|| RuntimeError::denied("plugin is absent from the runtime catalog"))?;
        if expected.schema_hash != pinned.schema_hash {
            return Err(RuntimeError::denied(
                "sealed plugin changed; reopen the runtime",
            ));
        }
        let declaration = pinned
            .schema
            .duplex_streams
            .get(stream)
            .cloned()
            .ok_or_else(|| {
                RuntimeError::unsupported("duplex stream is absent from the sealed plugin")
            })?;
        if declaration.name != stream
            || declaration.required_capability.is_empty()
            || !pinned
                .schema
                .capabilities
                .contains_key(&declaration.required_capability)
            || declaration.max_chunk_bytes == 0
            || declaration.max_chunk_bytes > op_state_store::MAX_DUPLEX_CHUNK_BYTES
            || declaration.buffer_bytes < declaration.max_chunk_bytes
            || declaration.buffer_bytes > op_state_store::MAX_DUPLEX_BUFFER_BYTES
        {
            return Err(RuntimeError::denied(
                "sealed duplex stream declaration is invalid",
            ));
        }
        Ok((pinned, declaration))
    }

    pub(crate) async fn authorize_duplex_stream(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        stream: &str,
    ) -> Result<(), RuntimeError> {
        let (_, declaration) = self.pinned_duplex_stream(plugin, stream)?;
        self.require_capability(caller, &declaration.required_capability)
            .await
            .inspect_err(|error| self.log_refusal(caller, plugin, stream, error))?;
        crate::runtime_fuse::admit_stopped_chatbot_call(self.catalog_dir(), caller, plugin, stream)
            .await
            .map_err(|_| {
                RuntimeError::denied(
                    "stopped chatbot may only call identity_sled.rename_container or identity_sled.touch_session",
                )
            })?;
        Ok(())
    }

    /// One read, write or poll on an admitted stream. The seal, committed
    /// identity, container init and published grants are all checked again;
    /// only the native container inventory lookup is left to admission.
    pub(crate) async fn authorize_duplex_io(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        stream: &str,
    ) -> Result<DuplexStreamDecl, RuntimeError> {
        let (_, declaration) = self.pinned_duplex_stream(plugin, stream)?;
        caller
            .authority
            .revalidate_stream()
            .await
            .map_err(|_| RuntimeError::denied("identity authority is no longer valid"))?;
        let grants = crate::runtime_fuse::login_grants(self, caller)
            .await
            .map_err(|_| RuntimeError::denied("current grants are unavailable"))?;
        if !grants.contains(&declaration.required_capability) {
            return Err(RuntimeError::denied(
                "current exact-principal capability is required",
            ));
        }
        crate::runtime_fuse::admit_stopped_chatbot_call(self.catalog_dir(), caller, plugin, stream)
            .await
            .map_err(|_| {
                RuntimeError::denied(
                    "stopped chatbot may only call identity_sled.rename_container or identity_sled.touch_session",
                )
            })?;
        Ok(declaration)
    }

    fn log_refusal(&self, caller: &VerifiedCaller, plugin: &str, method: &str, error: &RuntimeError) {
        let required = self
            .pinned_method(plugin, method)
            .ok()
            .and_then(|(_, declaration)| declaration.required_capability)
            .or_else(|| {
                let (_, stream) = self.pinned_duplex_stream(plugin, method).ok()?;
                Some(stream.required_capability)
            })
            .unwrap_or_default();
        crate::admission::record_refusal(&caller.principal_id, plugin, method, &required, &error.message);
    }

    pub(crate) async fn authorize_nested(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
    ) -> Result<(), RuntimeError> {
        self.check_nested(caller, plugin, method)
            .await
            .inspect_err(|error| self.log_refusal(caller, plugin, method, error))
    }

    async fn check_nested(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
    ) -> Result<(), RuntimeError> {
        let (_, declaration) = self.pinned_method(plugin, method)?;
        let required = declaration
            .required_capability
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RuntimeError::denied("sealed method has no exact capability"))?;
        if plugin == "ctl_plane_chatbot" {
            self.authorize_chatbot(caller, method, required).await?;
        } else {
            self.require_capability(caller, required).await?;
        }
        crate::runtime_fuse::admit_stopped_chatbot_call(self.catalog_dir(), caller, plugin, method)
            .await
            .map_err(|_| {
                RuntimeError::denied(
                    "stopped chatbot may only call identity_sled.rename_container or identity_sled.touch_session",
                )
            })?;
        Ok(())
    }

    /// A direct mount can advertise a native installation method only for
    /// an owner with the matching standalone resource. Do not change nested
    /// delegated admission: it resolves the original requester's binding.
    pub(crate) async fn authorize_mounted_method(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
    ) -> Result<(), RuntimeError> {
        self.authorize_nested(caller, plugin, method).await?;
        if plugin == op_plugins::state_plugins::linux_desktop::PLUGIN {
            crate::desktop_resources::authorize_mounted_installation(self, caller, method)
                .await
                .inspect_err(|error| self.log_refusal(caller, plugin, method, error))?;
        }
        Ok(())
    }

    async fn authorize_chatbot(
        &self,
        caller: &VerifiedCaller,
        method: &str,
        required: &str,
    ) -> Result<(), RuntimeError> {
        self.authorize_chatbot_access(caller, Some((method, required)))
            .await
    }

    /// A capability alone never establishes ownership of the configured chatbot.
    pub(crate) async fn require_chatbot_owner(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<(), RuntimeError> {
        self.authorize_chatbot_access(caller, None).await
    }

    async fn authorize_chatbot_access(
        &self,
        caller: &VerifiedCaller,
        request: Option<(&str, &str)>,
    ) -> Result<(), RuntimeError> {
        caller
            .authority
            .revalidate()
            .await
            .map_err(|_| RuntimeError::denied("identity authority is no longer valid"))?;
        let principal = caller.principal_id.clone();
        let session = caller.session_id.clone();
        let genesis = caller.session_genesis.clone();
        let key = caller.claims().wireguard_pubkey.clone();
        let required = request.map(|(_, capability)| capability.to_owned());
        let owner_only = request.is_none_or(|(method, _)| method == "set_config");
        let store = self.identity_store().clone();
        tokio::task::spawn_blocking(move || {
            let document = crate::admission::read_grant_document()?;
            let link = crate::grant_document::chatbot_owner(&document)
                .map_err(|_| RuntimeError::denied("invalid chatbot ownership policy"))?;
            let granted = || {
                required.as_ref().is_some_and(|capability| {
                    crate::grant_document::capabilities_for_principal(&document, &principal)
                        .contains(capability)
                })
            };
            let Some((owner, chatbot)) = link else {
                if required.is_none() {
                    return Err(RuntimeError::denied(
                        "configured chatbot human owner is required",
                    ));
                }
                return if granted() {
                    Ok(())
                } else {
                    Err(RuntimeError::denied(
                        "current exact-principal capability is required",
                    ))
                };
            };
            let target_matches =
                crate::identity_binding::configured_chatbot_key().is_some_and(|value| {
                    op_identity::session::derive_principal_id(&value) == chatbot
                        && (principal != chatbot || value == key)
                });
            if !target_matches
                || op_identity::session::derive_principal_id(&key) != principal
                || op_identity::session::derive_session_id(&key) != session
            {
                return Err(RuntimeError::denied(
                    "chatbot identity binding does not match",
                ));
            }
            let kind = if principal == owner {
                "human"
            } else if principal == chatbot && !owner_only && granted() {
                "service"
            } else {
                return Err(RuntimeError::denied(
                    "configured chatbot human owner is required",
                ));
            };
            let revision = store
                .read_identity_revision(&session)
                .map_err(|error| RuntimeError::backend(error.into()))?;
            if !revision.record.is_some_and(|record| {
                record.active
                    && record.principal_kind.as_deref() == Some(kind)
                    && record.wireguard_pubkey == key
                    && record.session_genesis == genesis
            }) {
                return Err(RuntimeError::denied(
                    "chatbot caller must have its own live identity",
                ));
            }
            Ok(())
        })
        .await
        .map_err(RuntimeError::from)?
    }
    pub(crate) async fn can_read_plugin(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
    ) -> Result<bool, RuntimeError> {
        if plugin == op_plugins::state_plugins::browser_desktop::PLUGIN_NAME {
            // Only the explicit, human-bound private selection admits this state.
            return Ok(false);
        }
        let grants = self.current_grants(caller).await?;
        let (schema_hash, methods) =
            crate::sealed_schema_reader::read_manifest_pinned_methods(self.catalog_dir(), plugin)?;
        if self
            .catalog()
            .plugin(plugin)
            .map(|p| p.schema_hash.as_str())
            != Some(schema_hash.as_str())
        {
            return Ok(false);
        }
        Ok(methods.iter().any(|method| {
            method.side_effect == op_state_store::SideEffect::Read
                && method
                    .required_capability
                    .as_ref()
                    .is_some_and(|cap| grants.contains(cap))
        }))
    }

    /// Read gate for the renderer principal only. Unlike `can_read_plugin`
    /// (the requesting human's own disclosure gate), a capability-free read
    /// satisfies the renderer: rendering must not lose a plugin merely
    /// because its reads need no grant. The sealed-schema pin check is the
    /// same. Never use this with an end-user caller.
    pub(crate) async fn can_render_plugin(
        &self,
        renderer: &VerifiedCaller,
        plugin: &str,
    ) -> Result<bool, RuntimeError> {
        let grants = self.current_grants(renderer).await?;
        self.can_render_with_grants(&grants, plugin)
    }

    // A single catalog observation can check many plugins with the same
    // renderer grants. The caller must take them again before disclosure.
    pub(crate) fn can_render_with_grants(
        &self,
        grants: &HashSet<String>,
        plugin: &str,
    ) -> Result<bool, RuntimeError> {
        // Desktop is never part of generated UI or a renderer's subscription.
        if plugin == op_plugins::state_plugins::browser_desktop::PLUGIN_NAME {
            return Ok(false);
        }
        let (schema_hash, methods) =
            crate::sealed_schema_reader::read_manifest_pinned_methods(self.catalog_dir(), plugin)?;
        if self
            .catalog()
            .plugin(plugin)
            .map(|p| p.schema_hash.as_str())
            != Some(schema_hash.as_str())
        {
            return Ok(false);
        }
        let visible = methods.iter().any(|method| {
            method.side_effect == op_state_store::SideEffect::Read
                && method
                    .required_capability
                    .as_ref()
                    .is_none_or(|cap| grants.contains(cap))
        });
        // The catalog omits unreadable plugins. Report one denial per outage
        // without changing disclosure or repeating it on every observation.
        if plugin == op_plugins::state_plugins::threetched::PLUGIN_NAME {
            let reported = &self.inner.picker_read_denial_reported;
            if visible {
                reported.store(false, Ordering::Relaxed);
            } else if let Some(capability) = methods
                .iter()
                .find(|method| method.name == op_plugins::state_plugins::threetched::PICKER_OPTIONS)
                .filter(|method| method.side_effect == op_state_store::SideEffect::Read)
                .and_then(|method| method.required_capability.as_deref())
                && !reported.swap(true, Ordering::Relaxed)
            {
                tracing::warn!(
                    required_capability = capability,
                    "threetched schema withheld: check the configured chatbot renderer's picker read grant"
                );
            }
        }
        Ok(visible)
    }

    /// Arguments with their declared integers restored (browser door Values carry every number
    /// as a double). Applied at every entry before the first argument digest, so the checkpoint,
    /// the FUSE-bound call and the receipt all digest the same arguments; idempotent.
    fn declared_arguments(&self, plugin: &str, method: &str, args: Value) -> Value {
        match self.pinned_method(plugin, method) {
            Ok((_, declaration)) => {
                crate::schema_integer_arguments::restore_declared_integers(&declaration, args)
            }
            // The unchanged arguments meet the same refusal further on.
            Err(_) => args,
        }
    }

    pub(crate) fn call<'a>(
        &'a self,
        mut caller: VerifiedCaller,
        plugin: &'a str,
        method: &'a str,
        args: Value,
        operation_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<RuntimeResult, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            use op_plugins::state_plugins::chat_sdk;
            if plugin == chat_sdk::PLUGIN_NAME && method == chat_sdk::READ_SHARED_LINK_METHOD
                && caller.shared_link_operation != Some(operation_id)
            {
                return Err(RuntimeError::denied("shared links require a mounted chat tool call"));
            }
            if crate::runtime_desktop::policy::is_settings(plugin, method) {
                caller.settings_mount(operation_id)?;
            }
            if crate::ui_decision::is_decision(plugin, method) {
                crate::ui_decision::require_carrier(&caller, operation_id)?;
            }
            if crate::desktop_provider::is_attachment(plugin, method) {
                crate::desktop_provider::require_carrier(&caller, operation_id)?;
            }
            let args = self.declared_arguments(plugin, method, args);
            let args =
                crate::runtime_chat::with_picker_model(self, &caller, plugin, method, args).await;
            if crate::runtime_chat::is_checkpointed_chat_entry(plugin, method) {
                caller.require_execution_checkpoint();
            }
            let context = self.execution_context(&caller, plugin, method, operation_id)?;
            // Overlapping native work is refused here, before the execution
            // queue and without waiting. The reservation is bound to the live
            // attachment and released when this operation ends, on every path.
            let native = match self.pinned_method(plugin, method) {
                Ok((_, declaration)) if crate::desktop_provider::is_native(declaration.required_capability.as_deref()) => {
                    let grants = self.current_grants(&caller).await?;
                    crate::desktop_provider::admit_native(
                        &caller, declaration.required_capability.as_deref(), &grants, operation_id,
                    )?
                }
                _ => None,
            };
            caller.validate_chat_tool(plugin, method, &args)?;
            let chat_parent = caller.chat_turn.as_ref().map(|turn| turn.operation.to_string());
            self.inner
                .tracker
                .reserve_under_parent(context.clone(), chat_parent.as_deref().map(|id| (id, "chat_sdk.Turn")))
                .await
                .map_err(|_| {
                    RuntimeError::denied("execution checkpoint capacity or correlation refused")
                })?;
            let runtime = self.clone();
            let plugin = plugin.to_owned();
            let method = method.to_owned();
            // The detached native owner, never the transport waiter, reconciles
            // every outcome, including panic and withheld post-effect replies.
            tokio::spawn(async move {
                use futures::FutureExt as _;
                use op_execution_tracker::{ExecutionProof, ExecutionStatus as Status};
                let _native = native;
                let target = match runtime.checkpoint_target(&caller, &plugin, &method, &args, operation_id) {
                    Ok(target) => target,
                    Err(error) => {
                        if let Err(refusal) = runtime.checkpoint_rejection(&context, &plugin, &method).await {
                            let missing_method = runtime.catalog().plugin(&plugin).is_none() || error.is_unsupported();
                            let status = if missing_method { Status::Denied } else { Status::OutcomeUnknown };
                            runtime.tracker().finish(&context.operation_id, status, None).await
                                .map_err(|error| RuntimeError::unknown(error).at_operation(operation_id))?;
                            if !missing_method {
                                return Err(RuntimeError::unknown(refusal.into()).at_operation(operation_id));
                            }
                        }
                        return Err(error.at_operation(operation_id));
                    }
                };
                let owned = async {
                    runtime.checkpoint_transition(&context, &target, Status::Checking, None).await?;
                    if caller.execution.is_some() {
                        return Err(RuntimeError::denied("new operation requires persisted continuation and ancestor-root release"));
                    }
                    let mut desktop = if plugin == op_plugins::state_plugins::browser_desktop::PLUGIN_NAME && method == "open" {
                        let binding = caller.desktop_binding(operation_id)?;
                        Some(crate::runtime_desktop::Open::begin(&runtime, &caller, binding).await?)
                    } else {
                        None
                    };
                    // The sealed document is read once per call; call_owned reuses it.
                    let document = runtime.pinned_method_document(&plugin, &method)?;
                    runtime.checkpoint_preflight(&caller, &target, &args, &document.0, &document.1).await?;
                    // One location and resource from committed state, before
                    // any confirmation, admission or provider I/O.
                    let mut resolved = crate::desktop_resources::resolve_action(
                        &runtime, &caller, caller.call_path(), &target, &args,
                    ).await?;
                    // A disruptive action is never executed on request: commit
                    // one private proposal and end this interaction as pending,
                    // holding no execution slot while the human decides. Only
                    // the re-admission of an accepted proposal releases it, once.
                    if crate::desktop_resources::requires_confirmation(&resolved, &document.1)
                        && let Some(released) = runtime.consume_accepted_proposal(&caller, &resolved, &args).await?
                    {
                        resolved.confirmation = Some(released);
                    } else if crate::desktop_resources::requires_confirmation(&resolved, &document.1) {
                        caller.validate_chat_tool(&plugin, &method, &args)?;
                        let proposal = crate::desktop_resources::proposal(
                            &resolved, &args, caller.parent_operation_id(), chrono::Utc::now().timestamp(),
                        ).map_err(RuntimeError::before_effect)?;
                        let proposal_id = proposal.proposal_id.clone();
                        runtime.publish_proposal(&caller, proposal).await?;
                        return Err(RuntimeError::confirmation_pending(&proposal_id));
                    }
                    runtime.checkpoint_transition(&context, &target, Status::ReadyForAdmission, None).await?;
                    let completed = runtime.call_owned(
                        caller.clone(), plugin.clone(), method.clone(), args, operation_id, desktop.as_mut(), document,
                        resolved,
                    ).await?;
                    let proof = ExecutionProof {
                        operation_id: context.operation_id.clone(),
                        attempt: op_state_store::method_receipt::MethodEventProof {
                            event_id: completed.receipt.event_id, event_hash: completed.receipt.event_hash.clone(),
                        },
                        terminal: Some(op_state_store::method_receipt::MethodEventProof {
                            event_id: completed.receipt.terminal_event_id, event_hash: completed.receipt.terminal_event_hash.clone(),
                        }),
                    };
                    runtime.checkpoint_receipt_completed(&context, &target, proof.clone(), completed.sled_entry.clone()).await?;
                    // call_owned has returned: no root gate is retained here.
                    let status = match runtime.checkpoint_postflight(&caller, &target, &completed).await? {
                        GroundedOutcome::Succeeded => Status::Completed,
                        GroundedOutcome::DomainFailed => Status::DomainFailed,
                        GroundedOutcome::Unverified | GroundedOutcome::NeedsReview => {
                            runtime.checkpoint_transition(&context, &target, Status::NeedsReview, Some(proof)).await?;
                            return Err(RuntimeError::unknown(anyhow::anyhow!("response grounding requires review")));
                        }
                    };
                    runtime.checkpoint_transition(&context, &target, status, Some(proof)).await?;
                    if status == Status::Completed {
                        if let Some(desktop) = desktop {
                            desktop.completed();
                        }
                        // Push-only graph refresh: the completed change pushes it.
                        crate::system_graph_auto::after_completed(&runtime, &plugin, &method);
                    }
                    Ok(completed)
                };
                let outcome = std::panic::AssertUnwindSafe(owned).catch_unwind().await
                    .unwrap_or_else(|_| Err(RuntimeError::unknown(anyhow::anyhow!("native owner interrupted"))));
                if let Err(error) = outcome {
                    // Kind and transport-safe message only; the cause chain may
                    // carry provider credentials and is never logged.
                    tracing::warn!(operation_id = %operation_id, plugin = %plugin, method = %method,
                        kind = ?error.kind, message = %error.message, "native operation did not complete");
                    let recovery = runtime.core().recover_operation(&context.operation_id, &caller.principal_id, &caller.session_id);
                    let proof = recovery.as_ref().ok().and_then(|recovery| recovery.attempt.clone().map(|attempt|
                        ExecutionProof { operation_id: context.operation_id.clone(), attempt, terminal: recovery.terminal.clone() }));
                    let status = match recovery.as_ref().ok().map(|receipt| &receipt.status) {
                        Some(op_state_store::method_receipt::MethodRecoveryStatus::Completed) => Status::NeedsReview,
                        Some(op_state_store::method_receipt::MethodRecoveryStatus::Failed) => Status::FailedBeforeEffect,
                        _ if proof.is_none() && error.is_review() => Status::NeedsReview,
                        _ if proof.is_none() && error.is_cancelled() => Status::Cancelled,
                        _ if proof.is_none() && error.is_denied() => Status::Denied,
                        _ if proof.is_none() && error.is_pending_confirmation() => Status::Denied,
                        _ => Status::OutcomeUnknown,
                    };
                    if runtime.checkpoint_transition(&context, &target, status, proof.clone()).await.is_err() {
                        // Keep the reference even if the durable owner became
                        // unavailable; no missing proof is turned into success.
                        let _ = runtime.tracker().finish(&context.operation_id, status, proof).await;
                    }
                    return Err(error.at_operation(operation_id));
                }
                outcome
            }).await.map_err(|error| RuntimeError::unknown(error.into()).at_operation(operation_id))?
        })
    }
    pub(crate) async fn call_nested(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
        args: Value,
    ) -> Result<RuntimeResult, RuntimeError> {
        self.call(caller.clone(), plugin, method, args, Uuid::new_v4())
            .await
    }

    async fn call_owned(
        &self,
        mut caller: VerifiedCaller,
        plugin: String,
        method: String,
        args: Value,
        operation_id: Uuid,
        desktop: Option<&mut crate::runtime_desktop::Open>,
        document: (
            crate::sealed_schema_reader::ManifestPinnedSchemaDocument,
            MethodDecl,
        ),
        resolved: crate::desktop_resources::ResolvedAction,
    ) -> Result<RuntimeResult, RuntimeError> {
        if caller.execution.is_none() {
            self.inner.execution.require_open()?;
        }
        self.authorize_nested(&caller, &plugin, &method).await?;
        if caller.call_path.len() >= 16
            || caller
                .call_path
                .iter()
                .any(|(p, m)| p == &plugin && m == &method)
        {
            return Err(RuntimeError::denied(
                "recursive native operation is not admitted",
            ));
        }
        // Acquire in the same order as drain. A queued turn must never hold
        // the native gate needed by the previous turn's tools or completion.
        use op_plugins::state_plugins::chat_sdk;
        let _chat = if plugin == chat_sdk::PLUGIN_NAME && method == chat_sdk::TURN_METHOD {
            if caller.execution.is_some() || caller.chat_turn.is_some() {
                return Err(RuntimeError::denied("nested chat turn is not admitted"));
            }
            Some(self.inner.execution.chat.lock().await)
        } else {
            None
        };
        caller.call_path.push((plugin.clone(), method.clone()));
        if caller.execution.is_none() {
            caller.execution = Some(if let Some(pending) = desktop.as_deref() {
                tokio::select! {
                    biased;
                    _ = pending.closed() => return Err(RuntimeError::cancelled("desktop request closed")),
                    admitted = self.inner.execution.admit() => admitted?,
                }
            } else {
                self.inner.execution.admit().await?
            });
        }
        // The effect boundary is after queueing, not the transport's first check.
        self.authorize_nested(&caller, &plugin, &method).await?;
        // Backends receive the plugin schema. The call read the sealed document
        // once before preflight; after queueing, the SHM manifest must still
        // name that seal.
        let (pinned, declaration) = document;
        let manifest = crate::sealed_schema_reader::manifest_plugins(self.catalog_dir())
            .map_err(RuntimeError::unknown)?;
        if manifest.get(&plugin) != Some(&pinned.schema_hash) {
            return Err(RuntimeError::denied(
                "sealed plugin changed; reopen the runtime",
            ));
        }
        let args = crate::schema_integer_arguments::restore_declared_integers(&declaration, args);
        op_state_store::method_receipt::validate_json_size(
            &args,
            op_state_store::method_receipt::MAX_METHOD_ARGUMENT_BYTES,
        )?;
        crate::method_contract_admission::validate_admitted_arguments(&declaration, &args)?;
        let effect_target =
            self.checkpoint_target(&caller, &plugin, &method, &args, operation_id)?;
        self.checkpoint_preflight(&caller, &effect_target, &args, &pinned, &declaration)
            .await?;
        // Repeat admission after waiting for execution: the same requester,
        // seal, arguments, scope, resource and revisions, or nothing runs.
        crate::desktop_resources::confirm_unchanged(self, &caller, &resolved, &effect_target, &args)
            .await?;
        caller.sealed_identity = Some(format!(
            "{}{}",
            op_identity::sealed_id::INLINE_PREFIX,
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(self.identity_wire(&caller).await?)
        ));
        crate::runtime_identity::authorize_protected(self, &caller, &plugin, &method, &args)
            .await?;
        let audit_value = if plugin == "elevation" && method == "authorize_task" {
            crate::task_elevation::audit_arguments(&args)
        } else if crate::runtime_desktop::policy::is_settings(&plugin, &method) {
            crate::runtime_desktop::policy::audit_arguments(&args)
        } else {
            args.clone()
        };
        let mutation = CoreMutation {
            plugin_id: plugin.clone(),
            object_path: format!("/org/opdbus/v1/plugins/{plugin}"),
            operation: CoreOperation::CallMethod,
            member_name: method.clone(),
            value: audit_value,
            actor_id: caller.principal_id.clone(),
            capability_id: declaration.required_capability.clone().unwrap_or_default(),
            idempotency_key: operation_id.to_string(),
        };
        caller.validate_chat_tool(&plugin, &method, &args)?;
        let operation = self
            .core()
            .begin_operation_attributed(
                &operation_id.to_string(),
                &caller.principal_id,
                &caller.session_id,
                &mutation,
                &pinned.schema_hash,
                caller
                    .checkpoint
                    .as_ref()
                    .map(|checkpoint| &checkpoint.attribution),
                &effect_target.arguments_digest,
                (caller.system_graph_refresh_operation == Some(operation_id))
                    .then_some(op_state_store::method_receipt::MethodOrigin::SystemGraphAutoRefresh),
            )
            .map_err(|error| RuntimeError::unknown(error).at_operation(operation_id))?;
        let control_context = self.execution_context(&caller, &plugin, &method, operation_id)?;
        let control_target = effect_target;
        self.checkpoint_transition(
            &control_context,
            &control_target,
            op_execution_tracker::ExecutionStatus::Running,
            Some(op_execution_tracker::ExecutionProof {
                operation_id: operation_id.to_string(),
                attempt: operation.attempt().clone(),
                terminal: None,
            }),
        )
        .await?;
        let ctx = BackendContext {
            runtime: self,
            caller: &caller,
            schema: &pinned.schema,
            declaration: &declaration,
            checkpoint: caller.checkpoint.as_deref(),
            checkpoint_target: &control_target,
            resolved: &resolved,
            operation_id,
            request_event_id: operation.attempt().event_id,
            request_event_hash: operation.attempt().event_hash.clone(),
            operation: &operation,
        };
        let execution = caller.execution.as_ref().expect("admitted execution");
        let dispatch_index = execution.dispatch(operation_id, caller.call_path.len() > 1)?;
        let correlate = |error: RuntimeError| {
            error
                .with_nested_operations(execution.nested_after(dispatch_index))
                .at_operation(operation_id)
        };
        let dispatched = match caller.validate_chat_tool(&plugin, &method, &args) {
            Ok(()) => self.dispatch(&ctx, &plugin, &method, &args, desktop).await,
            Err(error) => Err(error),
        };
        let outcome = match dispatched {
            Ok(outcome) => outcome,
            Err(mut error) => {
                // Keep native ordering through the failure commit only. A
                // retained transport error must not hold a publication lock.
                let publication = error.guard.take();
                tracing::warn!(
                    operation_id = %operation_id,
                    plugin = %plugin,
                    method = %method,
                    event_id = ctx.operation.attempt().event_id,
                    event_hash = %ctx.operation.attempt().event_hash,
                    // Kind and transport-safe message only, as at the owner's
                    // own warning; the cause chain is never logged.
                    kind = ?error.kind,
                    message = %error.message,
                    "native dispatch failed for admitted operation"
                );
                let nested = execution.nested_after(dispatch_index);
                let before_effect = error.proves_before_effect(operation_id, !nested.is_empty());
                let mut updates = std::mem::take(&mut error.additional);
                if let Some((state, scope)) = error.observed.take() {
                    updates.push(BackendProjection {
                        plugin_id: plugin.clone(),
                        object_path: mutation.object_path.clone(),
                        schema_hash: pinned.schema_hash.clone(),
                        state,
                        scope,
                    });
                }
                // Empty observations are not evidence of no effect: a wrapper
                // may have already committed a nested operation.
                let recorded = if before_effect {
                    self.core().fail_operation_before_effect_with_updates(
                        &operation,
                        UnsupportedBeforeEffect::new(
                            "native_operation_refused",
                            "native owner refused before effect",
                        ),
                        updates,
                    )
                } else {
                    self.core()
                        .outcome_unknown_with_updates(&operation, updates)
                };
                drop(publication);
                if before_effect && recorded.is_ok() {
                    error.kind = ErrorKind::FailedBeforeEffect;
                    error.message = "method_failed_before_effect".into();
                } else {
                    error.kind = ErrorKind::Unknown;
                    error.message = "method_outcome_unknown".into();
                }
                return Err(error
                    .with_nested_operations(nested)
                    .at_operation(operation_id));
            }
        };
        let BackendOutcome {
            result,
            state,
            scope,
            additional,
            guard: _guard,
        } = outcome;
        if let Err(error) =
            crate::method_contract_admission::validate_admitted_output(&declaration, &result)
        {
            let mut updates = additional;
            updates.push(BackendProjection {
                plugin_id: plugin,
                object_path: mutation.object_path.clone(),
                schema_hash: pinned.schema_hash,
                state,
                scope,
            });
            let _ = self
                .core()
                .outcome_unknown_with_updates(&operation, updates);
            return Err(correlate(RuntimeError::unknown(error)));
        }
        // A mutation must commit the state it produced in this same terminal
        // record (owner, 2026-11-22), so SHM, value.json and state streams are
        // current at completion. Report-only: the effect has already happened,
        // so refusing here could only turn a completed call into an unknown
        // outcome. Hard enforcement belongs before dispatch, per native owner.
        if declaration.side_effect == op_state_store::SideEffect::Mutation
            && mutation_left_state_unreported(&plugin, &state, &additional)
        {
            tracing::warn!(
                operation_id = %operation_id,
                plugin = %plugin,
                method = %method,
                "mutation_state_unreported: completed mutation committed no state for its plugin"
            );
        }
        let refreshed = plugin == "identity_sled"
            && method == "refresh_credential"
            && result.get("refreshed").and_then(Value::as_bool) == Some(true);
        let refresh_publication = matches!(&state, BackendStateUpdate::IdentityPublished(_));
        let committed_scope = if plugin == "identity_sled" {
            StateScope::Public
        } else {
            scope.clone()
        };
        let committed_path = mutation.object_path.clone();
        let commit = BackendCommit {
            mutation,
            scope,
            schema_hash: pinned.schema_hash,
            state,
            result: Some(result.clone()),
        };
        let receipt = self
            .core()
            .complete_operation_with_updates(&operation, commit, additional)
            .map_err(|error| correlate(RuntimeError::unknown(error)))?;
        // complete_operation has validated the actual result and committed its
        // private digest/proof. Capture before any current-role/disclosure or
        // post-commit failure can discard the only original response body.
        let mut completed_target = control_target.clone();
        completed_target.result_digest = Some(BridgeCore::method_value_digest(&result)?);
        // Only tool calls and chat (requires_checkpoint) carry a capture owner;
        // a plain direct call's original body is the committed receipt itself.
        match caller.checkpoint.as_ref() {
            Some(checkpoint) => checkpoint
                .owner
                .capture_completed(self, &caller, &completed_target, &result, &receipt)
                .await
                .map_err(correlate)?,
            None if caller.requires_checkpoint => {
                return Err(correlate(RuntimeError::review(
                    "completed response owner unavailable",
                )));
            }
            None => {}
        }
        // Built here, written by the tracker's ReceiptCompleted commit
        // (checkpoint_record): tracker response and sled append are one action.
        let sled_entry = crate::runtime_sled_ledger::entry_for(
            &caller,
            &plugin,
            &method,
            &declaration,
            &args,
            &result,
            &receipt,
        );
        let effective_hash = self
            .core()
            .committed_snapshot(&committed_scope, &plugin, &committed_path)
            .map_err(|error| correlate(RuntimeError::unknown(error)))?
            .map(|snapshot| snapshot.effective_hash)
            .unwrap_or_default();
        let post_commit = async {
            self.workspace()
                .after_commit(&ctx, &plugin, &method, &result)
                .await?;
            self.network()
                .after_commit(&ctx, &plugin, &method, &result)
                .await?;
            if plugin == "agents" {
                crate::runtime_agents::after_commit(&ctx, &method, &result).await;
            } else if plugin == "cognitive" && matches!(method.as_str(), "search" | "search_outcome") {
                crate::runtime_cognitive::search_committed(&ctx, &result);
            }
            Ok::<(), RuntimeError>(())
        }
        .await;
        if let Err(error) = post_commit {
            return Err(correlate(RuntimeError::unknown(error.into())));
        }
        let native_root_upgraded = plugin == "identity_sled"
            && method == "upgrade_own_native_root"
            && result
                .get("committed_revision")
                .and_then(Value::as_u64)
                .is_some();
        let mut disclosure_caller = if refreshed {
            if !refresh_publication {
                return Err(correlate(RuntimeError::unknown(anyhow::anyhow!(
                    "refresh lacks its paired native publication"
                ))));
            }
            crate::runtime_identity::refreshed_caller(&caller, &receipt)
                .await
                .map_err(|error| correlate(RuntimeError::unknown(error)))?
        } else if native_root_upgraded {
            // Root replacement intentionally changes the container init PID.
            // Resolve the same authored identity against the newly committed
            // binding; the original authority remains correctly pinned to the
            // pre-upgrade process and is never weakened.
            let mut current = crate::runtime_fuse::resolve_session_caller(
                self,
                &op_core::projection_shm::shm_state_dir(),
                &caller.session_id,
            )
            .await
            .map_err(|error| correlate(RuntimeError::unknown(error)))?;
            if current.claims() != caller.claims()
                || current.principal_id != caller.principal_id
                || current.session_genesis != caller.session_genesis
            {
                return Err(correlate(RuntimeError::unknown(anyhow::anyhow!(
                    "upgraded native binding resolved another authored identity"
                ))));
            }
            current.sealed_identity = caller.sealed_identity.clone();
            current
        } else {
            caller.for_background()
        };
        disclosure_caller.checkpoint = caller.checkpoint.clone();
        let completed = RuntimeResult {
            result,
            receipt,
            effective_hash,
            disclosure_caller,
            checkpoint_target: completed_target,
            sled_entry,
        };
        self.revalidate_result(&completed, &plugin, &method)
            .await
            .map_err(correlate)?;
        Ok(completed)
    }

    async fn dispatch(
        &self,
        ctx: &BackendContext<'_>,
        plugin: &str,
        method: &str,
        args: &Value,
        desktop: Option<&mut crate::runtime_desktop::Open>,
    ) -> Result<BackendOutcome, RuntimeError> {
        if plugin == op_plugins::state_plugins::browser_desktop::PLUGIN_NAME && method == "open" {
            return desktop
                .ok_or_else(|| RuntimeError::unsupported_before_effect("desktop access denied"))?
                .prepare(ctx, args)
                .await;
        }
        if crate::runtime_desktop::policy::is_settings(plugin, method) {
            return crate::runtime_desktop::policy::set_mode(ctx, args).await;
        }
        if crate::ui_decision::is_decision(plugin, method) {
            return crate::ui_decision::decide(ctx, args).await;
        }
        if crate::desktop_provider::is_attachment(plugin, method) {
            return crate::desktop_provider::dispatch(ctx, method, args).await;
        }
        if crate::desktop_provider::is_player_method(plugin, method) {
            return crate::desktop_provider::player(ctx, method, args).await;
        }
        if plugin == "incus" && matches!(method, "create_instance" | "reconcile_creation") {
            return crate::runtime_creation::dispatch(ctx, method, args).await;
        }
        if crate::runtime_platform::supports(plugin, method) {
            return crate::runtime_platform::dispatch(ctx, plugin, method, args).await;
        }
        if crate::runtime_chat::supports(plugin, method) {
            return self.chat().dispatch(ctx, plugin, method, args).await;
        }
        if crate::runtime_cognitive::supports(plugin, method) {
            return self
                .inner
                .cognitive
                .dispatch(ctx, plugin, method, args)
                .await;
        }
        if crate::runtime_execution_delegation::supports(plugin, method) {
            return crate::runtime_execution_delegation::dispatch(ctx, method, args).await;
        }
        if crate::runtime_agents::supports(plugin, method) {
            return crate::runtime_agents::dispatch(ctx, method, args).await;
        }
        if crate::runtime_workspace::supports(plugin, method) {
            return crate::runtime_workspace::dispatch(ctx, plugin, method, args).await;
        }
        if crate::runtime_network::supports(plugin, method) {
            return self.network().dispatch(ctx, plugin, method, args).await;
        }
        if crate::runtime_tunnel::supports(plugin, method) {
            return crate::runtime_tunnel::dispatch(ctx, method, args).await;
        }
        if plugin == op_plugins::state_plugins::tls::PLUGIN_NAME {
            return crate::runtime_tls::dispatch(ctx, method, args).await;
        }
        if crate::runtime_sled_ledger::supports(plugin, method) {
            return crate::runtime_sled_ledger::dispatch(ctx, args).await;
        }
        if plugin == "elevation" {
            let result = crate::task_elevation::dispatch(self, ctx.caller, method, args).await?;
            return Ok(BackendOutcome {
                result,
                state: BackendStateUpdate::Unchanged,
                scope: ctx.caller.private_scope(),
                additional: Vec::new(),
                guard: None,
            });
        }
        if crate::runtime_identity_owner::supports(plugin, method) {
            let mut outcome =
                crate::runtime_identity_owner::dispatch(ctx, plugin, method, args).await?;
            if plugin == "identity_sled"
                && matches!(method, "get_own_identity" | "provision_container")
                && let Some(projection) = crate::runtime_desktop::initial_projection(ctx).await
            {
                outcome.additional.push(projection);
            }
            return Ok(outcome);
        }
        if crate::runtime_misc::supports(plugin, method) {
            return crate::runtime_misc::dispatch(ctx, plugin, method, args).await;
        }
        Err(RuntimeError::unsupported_before_effect(
            "sealed method has no retained native owner",
        ))
    }

    /// Called only with a backend-observed state and its native ordering guard.
    /// Taking the outer execution gate here would invert observer/native locks.
    pub(crate) async fn publish_backend_state(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        state: BackendStateUpdate,
        scope: StateScope,
    ) -> Result<(), RuntimeError> {
        caller
            .authority
            .revalidate()
            .await
            .map_err(|_| RuntimeError::denied("observation owner is no longer valid"))?;
        self.commit_observation(caller, plugin, state, scope)
    }

    /// Commit one proposal into the requester's private gemma_brain root,
    /// apart from the editable workspace fields. Lapsed proposals are dropped
    /// and the number of open ones is bounded. The commit is ledgered like
    /// any other committed state.
    pub(crate) async fn publish_proposal(
        &self,
        caller: &VerifiedCaller,
        proposal: op_plugins::state_plugins::gemma_brain::workspace::UiProposal,
    ) -> Result<(), RuntimeError> {
        use op_plugins::state_plugins::gemma_brain::workspace::{
            MAX_PENDING_UI_PROPOSALS, UI_PROPOSALS_FIELD, UiProposal,
        };
        caller
            .authority
            .revalidate()
            .await
            .map_err(|_| RuntimeError::denied("proposal owner is no longer valid"))?;
        let _serialized = crate::ui_decision::PROPOSALS.lock().await;
        let scope = caller.private_scope();
        let path = op_plugins::canonical::plugin_path("gemma_brain");
        let current = self
            .core()
            .backend_snapshot(&scope, "gemma_brain", &path)
            .map_err(|error| RuntimeError::before_effect(error.into()))?;
        let mut proposals: std::collections::BTreeMap<String, UiProposal> = match current
            .as_ref()
            .and_then(|snapshot| snapshot.state.get(UI_PROPOSALS_FIELD))
        {
            None | Some(Value::Null) => Default::default(),
            Some(value) => serde_json::from_value(value.clone())?,
        };
        proposals.retain(|_, live| live.is_live(proposal.created_at));
        if proposals.len() >= MAX_PENDING_UI_PROPOSALS {
            return Err(RuntimeError::denied("too many pending confirmations"));
        }
        proposals.insert(proposal.proposal_id.clone(), proposal);
        self.commit_observation(
            caller,
            "gemma_brain",
            BackendStateUpdate::Fields(serde_json::json!({ UI_PROPOSALS_FIELD: proposals })),
            scope,
        )
    }

    /// Consume the accepted proposal this re-admission names, if the freshly
    /// resolved action is exactly the one the human accepted. Without a
    /// release marker nothing is consumed; a mismatch spends the proposal.
    pub(crate) async fn consume_accepted_proposal(
        &self,
        caller: &VerifiedCaller,
        resolved: &crate::desktop_resources::ResolvedAction,
        args: &Value,
    ) -> Result<Option<String>, RuntimeError> {
        use op_plugins::state_plugins::gemma_brain::workspace::{
            UI_PROPOSALS_FIELD, UiProposal, UiProposalStatus,
        };
        let Some(release) = caller.ui_release.as_deref() else { return Ok(None) };
        let _serialized = crate::ui_decision::PROPOSALS.lock().await;
        let scope = caller.private_scope();
        let path = op_plugins::canonical::plugin_path("gemma_brain");
        let current = self
            .core()
            .backend_snapshot(&scope, "gemma_brain", &path)
            .map_err(|error| RuntimeError::before_effect(error.into()))?;
        let mut proposals: std::collections::BTreeMap<String, UiProposal> = match current
            .as_ref()
            .and_then(|snapshot| snapshot.state.get(UI_PROPOSALS_FIELD))
        {
            None | Some(Value::Null) => Default::default(),
            Some(value) => serde_json::from_value(value.clone())?,
        };
        let now = chrono::Utc::now().timestamp();
        let Some(proposal) = proposals.remove(release) else {
            return Err(RuntimeError::denied("the accepted proposal is no longer available"));
        };
        let expected = crate::desktop_resources::proposal_action(resolved, args)
            .map_err(RuntimeError::before_effect)?;
        let released = proposal.status == UiProposalStatus::Accepted
            && proposal.decision.is_some()
            && proposal.is_live(now)
            && proposal.effect_operation_id == resolved.operation_id.to_string()
            && proposal.action == expected;
        proposals.retain(|_, live| live.is_live(now));
        // Spent either way: one accepted gesture releases at most one effect.
        self.commit_observation(
            caller,
            "gemma_brain",
            BackendStateUpdate::Fields(serde_json::json!({ UI_PROPOSALS_FIELD: proposals })),
            scope,
        )?;
        if !released {
            return Err(RuntimeError::denied(
                "the accepted action changed; a fresh request is required",
            ));
        }
        Ok(Some(proposal.proposal_id))
    }

    // Cleanup of a revoked resource may only remove its own attachment.
    // It may not require a still-valid viewer credential to do so.
    pub(crate) fn publish_desktop_release(
        &self,
        caller: &VerifiedCaller,
        release: crate::runtime_desktop::Release,
    ) -> Result<(), RuntimeError> {
        self.commit_observation(
            caller,
            op_plugins::state_plugins::browser_desktop::PLUGIN_NAME,
            release.into_update(caller)?,
            caller.private_scope(),
        )
    }

    fn commit_observation(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        state: BackendStateUpdate,
        scope: StateScope,
    ) -> Result<(), RuntimeError> {
        if let StateScope::Private {
            principal_id,
            session_id,
        } = &scope
        {
            if principal_id != &caller.principal_id || session_id != &caller.session_id {
                return Err(RuntimeError::denied("observation private owner mismatch"));
            }
        }
        // The runtime catalog is the sealed catalog loaded once from the
        // shm source. Admit against it instead of re-reading and re-parsing
        // the pinned blob from disk on every observation.
        let entry = self
            .catalog()
            .plugin(plugin)
            .ok_or_else(|| RuntimeError::denied("observation plugin absent from sealed catalog"))?;
        let schema: op_state_store::PluginSchema = entry
            .schema
            .as_ref()
            .map(|raw| serde_json::from_value(raw.clone()))
            .transpose()
            .map_err(|_| RuntimeError::denied("observation plugin schema is not typed"))?
            .ok_or_else(|| RuntimeError::denied("observation plugin has no sealed schema"))?;
        crate::method_contract_admission::admit_compiled_state_schema(&schema, plugin)?;
        let schema_hash = entry.schema_hash.clone();
        let mutation = CoreMutation {
            plugin_id: plugin.into(),
            object_path: format!("/org/opdbus/v1/plugins/{plugin}"),
            operation: CoreOperation::CallMethod,
            member_name: "committed_observation".into(),
            value: Value::Null,
            actor_id: caller.principal_id.clone(),
            capability_id: String::new(),
            idempotency_key: String::new(),
        };
        self.core()
            .commit_backend_state(BackendCommit {
                mutation,
                scope,
                schema_hash,
                state,
                result: None,
            })
            .map_err(|error| RuntimeError::unknown(anyhow::anyhow!("{}", error.message)))?;
        Ok(())
    }
    pub(crate) async fn configured_responder(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<VerifiedCaller, RuntimeError> {
        crate::runtime_identity::configured_responder(self, caller).await
    }
    pub(crate) async fn configured_renderer(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<VerifiedCaller, RuntimeError> {
        crate::runtime_identity::configured_renderer(self, caller).await
    }
    pub(crate) async fn create_project_container(
        &self,
        caller: &VerifiedCaller,
        operation_id: &str,
        project: &op_plugins::state_plugins::project::Project,
        image_fingerprint: &str,
        pool: &str,
    ) -> Result<op_cozo_store::NativeCreationRecord, RuntimeError> {
        crate::runtime_creation::create_project_container(
            self,
            caller,
            operation_id,
            project,
            image_fingerprint,
            pool,
        )
        .await
    }
}

/// True when a completed mutation commits no state for its own plugin, either
/// as its primary update or as an additional projection of the same plugin.
fn mutation_left_state_unreported(
    plugin: &str,
    state: &BackendStateUpdate,
    additional: &[BackendProjection],
) -> bool {
    matches!(state, BackendStateUpdate::Unchanged)
        && !additional.iter().any(|update| {
            update.plugin_id == plugin && !matches!(update.state, BackendStateUpdate::Unchanged)
        })
}

#[cfg(test)]
pub(crate) use tests::caller_fixture;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_state_report_detects_only_missing_own_plugin_state() {
        let projection = |plugin: &str, state: BackendStateUpdate| BackendProjection {
            plugin_id: plugin.into(),
            object_path: format!("/org/opdbus/v1/plugins/{plugin}"),
            schema_hash: "h".into(),
            scope: StateScope::Public,
            state,
        };
        let unchanged = BackendStateUpdate::Unchanged;
        assert!(mutation_left_state_unreported("net", &unchanged, &[]));
        assert!(mutation_left_state_unreported(
            "net",
            &unchanged,
            &[projection(
                "other",
                BackendStateUpdate::Replace(Value::Null)
            )]
        ));
        assert!(!mutation_left_state_unreported(
            "net",
            &BackendStateUpdate::Merge(serde_json::json!({"a": 1})),
            &[]
        ));
        assert!(!mutation_left_state_unreported(
            "net",
            &unchanged,
            &[projection(
                "net",
                BackendStateUpdate::Fields(serde_json::json!({"a": 1}))
            )]
        ));
    }

    struct RefusedAuthority;
    #[async_trait::async_trait]
    impl CallerAuthority for RefusedAuthority {
        async fn revalidate(&self) -> anyhow::Result<()> {
            anyhow::bail!("fixture authority refused")
        }
    }

    pub(crate) fn caller_fixture() -> VerifiedCaller {
        let directory = tempfile::tempdir().unwrap();
        let catalog = directory.path().join("catalog");
        let state = directory.path().join("state");
        let state = state.to_str().unwrap();
        let claims = SealedId {
            principal_id: op_identity::session::derive_principal_id("fixture-key"),
            principal_kind: "wireguard-principal".into(),
            session_id: op_identity::session::derive_session_id("fixture-key"),
            wireguard_pubkey: "fixture-key".into(),
            session_genesis: "genesis".into(),
            trace_id: "trace".into(),
            schema_version: 3,
            issued_at: 100,
            expires_at: 0,
            arrival_timestamp: 100,
            chain_head_at_arrival: "chain".into(),
            catalog_hash_at_arrival: "catalog".into(),
            head_timestamp_at_arrival: 99,
            transport_scope: "dbus,grpc,mcp,mqtt".into(),
            nextdns: None,
        };
        let wire = claims.seal().unwrap();
        let inline = claims.to_inline_ref().unwrap();
        let schema = op_state::StatePlugin::schema(
            &op_plugins::state_plugins::identity_sled::IdentitySledPlugin::new(),
        )
        .unwrap();
        op_blob::BlobStore::open(&catalog)
            .unwrap()
            .write(&op_blob::blobify_plugin_schema("identity_sled", schema))
            .unwrap();
        let private = serde_json::json!({"sleds":[{
            "session_id":claims.session_id,"wireguard_pubkey":claims.wireguard_pubkey,
            "principal_kind":"human","genesis":claims.session_genesis,"trace_id":claims.trace_id,
            "schema_version":claims.schema_version,"expires_at":claims.expires_at,
            "arrival_timestamp":claims.arrival_timestamp,"chain_head_at_arrival":claims.chain_head_at_arrival,
            "catalog_hash_at_arrival":claims.catalog_hash_at_arrival,
            "head_timestamp_at_arrival":claims.head_timestamp_at_arrival,"sealed_id":inline
        }],"events":[]});
        op_core::projection_shm::update_projection_with_credentials_in(
            state,
            "identity_sled",
            nix::unistd::getgid().as_raw(),
            |_| {
                Ok(Some((
                    br#"{"sleds":[],"events":[]}"#.to_vec(),
                    serde_json::to_vec(&private)?,
                )))
            },
        )
        .unwrap();
        let identity = crate::identity_receiver::verify_registered_for_test(
            crate::identity_receiver::verify_in(&catalog, state, &wire, "grpc", 150).unwrap(),
            Some(op_cozo_store::HumanPrincipalRecord {
                principal_id: claims.principal_id,
                human_pubkey: claims.wireguard_pubkey,
                display_alias: String::new(),
                registered_at: 1,
                revoked_at: 0,
            }),
        )
        .unwrap();
        let mut caller = VerifiedCaller::new(&identity, Arc::new(RefusedAuthority));
        caller.sealed_identity = Some(inline);
        caller
    }

    #[test]
    fn a_preflight_refusal_proves_no_effect_unless_it_carries_nested_evidence() {
        let operation = Uuid::new_v4();
        let refusal =
            RuntimeError::denied("no unique configured connection").refused_before_effect();
        assert!(refusal.proves_before_effect(operation, false));
        assert!(!refusal.proves_before_effect(operation, true));

        let nested = RuntimeError::denied("nested refusal")
            .with_nested_operations(vec![Uuid::new_v4()])
            .refused_before_effect();
        assert!(nested.is_denied());
        assert!(!nested.proves_before_effect(operation, false));

        let unknown = RuntimeError::unknown(anyhow::anyhow!("lost reply")).refused_before_effect();
        assert!(unknown.outcome_unknown());
    }

    #[test]
    fn ordinary_verified_callers_cannot_open_an_unbound_desktop() {
        let caller = caller_fixture();
        let operation = Uuid::new_v4();
        let refusal = caller.desktop_binding(operation).err().unwrap();
        assert!(refusal.is_denied());
        assert!(!refusal.outcome_unknown());
        assert!(caller.for_background().desktop_binding(operation).is_err());
        assert!(caller.settings_mount(operation).is_err());
        assert!(caller.for_background().settings_mount(operation).is_err());
    }

    #[tokio::test]
    async fn background_identity_retains_authority_but_not_the_execution_gate() {
        let admission = ExecutionAdmission::default();
        let mut caller = caller_fixture();
        caller.execution = Some(admission.admit().await.unwrap());
        caller
            .call_path
            .push(("notebooklm".into(), "notebook_query_start".into()));
        let background = caller.for_background();
        assert_eq!(background.claims(), caller.claims());
        assert_eq!(background.sealed_identity, caller.sealed_identity);
        assert!(Arc::ptr_eq(&background.authority, &caller.authority));
        assert!(background.execution.is_none());
        assert!(background.call_path.is_empty());
        drop(caller);
        assert!(admission.gate.try_lock().is_ok());
        assert!(background.authority.revalidate().await.is_err());
    }

    #[test]
    fn only_an_explicit_local_refusal_proves_no_effect() {
        let root = Uuid::new_v4();
        assert!(!RuntimeError::denied("denied").proves_before_effect(root, false));
        assert!(!RuntimeError::unsupported("unsupported").proves_before_effect(root, false));
        assert!(
            RuntimeError::before_effect(anyhow::anyhow!("native preflight"))
                .proves_before_effect(root, false)
        );
        assert!(
            RuntimeError::unsupported_before_effect("no owner").proves_before_effect(root, false)
        );
        assert!(
            !RuntimeError::before_effect(anyhow::anyhow!("native preflight"))
                .proves_before_effect(root, true)
        );
        assert!(
            !RuntimeError::before_effect(anyhow::anyhow!("native preflight"))
                .with_state(BackendStateUpdate::Unchanged, StateScope::Public)
                .proves_before_effect(root, false)
        );
    }

    #[test]
    fn nested_refusals_keep_both_locators_and_never_prove_outer_no_effect() {
        let root = Uuid::new_v4();
        let child = Uuid::new_v4();
        let nested =
            RuntimeError::before_effect(anyhow::anyhow!("child refused")).at_operation(child);
        assert!(!nested.proves_before_effect(root, false));
        let wrapped =
            RuntimeError::before_effect(RuntimeError::backend(anyhow::Error::new(nested)).into());
        assert!(!wrapped.proves_before_effect(root, false));
        let outer = wrapped.at_operation(root);
        assert_eq!(
            outer.operation_id.as_deref(),
            Some(root.to_string().as_str())
        );
        assert_eq!(outer.related_operation_ids, vec![child.to_string()]);
        assert!(!outer.proves_before_effect(root, false));
        let audited =
            RuntimeError::new(ErrorKind::FailedBeforeEffect, "method_failed_before_effect")
                .at_operation(root);
        assert!(audited.failed_before_effect());
        assert!(
            !audited.proves_before_effect(root, false),
            "a terminal cannot be reused as native proof"
        );
    }

    #[tokio::test]
    async fn a_successful_nested_dispatch_prevents_an_outer_no_effect_proof() {
        let admission = ExecutionAdmission::default();
        let execution = admission.admit().await.unwrap();
        let root = Uuid::new_v4();
        let child = Uuid::new_v4();
        let root_index = execution.dispatch(root, false).unwrap();
        let child_index = execution.dispatch(child, true).unwrap();
        assert!(execution.nested_after(child_index).is_empty());
        let nested = execution.nested_after(root_index);
        assert_eq!(nested, vec![child]);
        let refusal = RuntimeError::before_effect(anyhow::anyhow!("outer refused after child"));
        assert!(!refusal.proves_before_effect(root, !nested.is_empty()));
        let unknown =
            RuntimeError::unknown(refusal.with_nested_operations(nested).into()).at_operation(root);
        assert!(unknown.outcome_unknown());
        assert_eq!(unknown.related_operation_ids, vec![child.to_string()]);
    }

    #[tokio::test]
    async fn shutdown_rejects_queued_roots_without_cancelling_the_admitted_owner() {
        let admission = ExecutionAdmission::default();
        let active = admission.admit().await.unwrap();
        let waiting = admission.admit();
        tokio::pin!(waiting);
        std::future::poll_fn(|context| {
            assert!(waiting.as_mut().poll(context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        admission.begin_shutdown();
        assert!(admission.admit().await.is_err());
        assert!(admission.gate.try_lock().is_err());
        drop(active);
        assert!(waiting.await.is_err());
        admission.drain().await;
    }
}
