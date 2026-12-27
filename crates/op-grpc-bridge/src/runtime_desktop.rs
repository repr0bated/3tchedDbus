//! Host owner of browser_desktop. Opening a viewer requires the prepared
//! carrier; settings require only a direct operation on the human's mount.

#[path = "desktop_policy.rs"]
pub(crate) mod policy;

use std::sync::Arc;
use std::time::Duration;

use _3tched_fs::mounted::{
    DesktopCommand, DesktopDecision, DesktopPhase as GuardPhase, DesktopRefusal, DesktopReport,
    DesktopRight,
};
use anyhow::{Context as _, Result, ensure};
use op_cozo_store::{DesktopBinding as Owner, DesktopGeneration, DesktopMode, DesktopPolicy};
use serde::Deserialize;
use op_plugins::state_plugins::{
    browser_desktop::{
        BrowserDesktopState, CONFIGURE_CAPABILITY, CONTROL_CAPABILITY, DesktopAccess, DesktopPhase,
        OpenDesktopInput, OpenDesktopOutput, OpenDisposition, PLUGIN_NAME, START_CAPABILITY,
        VIEW_CAPABILITY,
    },
    identity_sled::ContainerIdentitySled,
};
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use uuid::Uuid;

use crate::{
    core::{BackendProjection, BackendStateUpdate},
    desktop_authority::Authority,
    desktop_capacity::{Capacity, Claim, Key},
    runtime::{BackendContext, BackendOutcome, Runtime, RuntimeError, VerifiedCaller},
    runtime_fuse::DesktopBinding,
};

/// Recover accounting using only the kernel lifetime captured by the identity's
/// authorized mount. Legacy rows may adopt a currently live mounted init as a
/// conservative upper bound for a previously untracked reservation.
pub(crate) async fn reconcile_init(runtime: &Runtime, owner: Owner, mounted: Option<op_cozo_store::DesktopInit>) -> Result<()> {
    let Some(capacity) = runtime.desktop().cloned() else { return Ok(()) };
    let store = runtime.identity_store().clone();
    let workspace = Key::for_owner(&owner)?;
    let publication = capacity.publication(workspace).await?;
    tokio::task::spawn_blocking(move || -> Result<()> {
        let _publication = publication;
        let Some(policy) = store.read_desktop_policy(&owner)? else { return Ok(()) };
        if policy.generation.is_none() && !policy.stop_pending { return Ok(()) }
        let Some(init) = policy.host_init.as_ref() else {
            if let Some(init) = mounted && !crate::desktop_authority::init_ended(&init)? {
                store.bind_desktop_init(&owner, &policy, init)?;
            }
            return Ok(());
        };
        if !crate::desktop_authority::init_ended(init)? { return Ok(()) }
        let began = capacity.begin_release(workspace, policy.generation.as_ref())?;
        let settled = store.reconcile_desktop_generation_for_init(
            &owner, policy.revision, policy.generation.as_ref(), None, Some(init.clone()),
        );
        if began {
            let cleared = settled.is_ok() || store.read_desktop_policy(&owner).ok().flatten().is_some_and(|p|
                p.generation.is_none() && !p.stop_pending && p.revision > policy.revision);
            capacity.finish_release(workspace, cleared);
        }
        settled?;
        Ok(())
    }).await?
}

pub(crate) fn human_workspace<'a>(
    sled: &'a ContainerIdentitySled,
    principal: &str,
    genesis: &str,
) -> Option<(&'a str, &'a str)> {
    let instance = sled.instance.as_ref()?;
    let config = instance.config.as_ref()?;
    let uuid = config.get("volatile.uuid")?;
    (sled.active
        && sled.is_anchored()
        && sled.principal_kind.as_deref() == Some("human")
        && sled.org_relation.is_none()
        && sled.btrfs_device.is_none()
        && !config.contains_key("user.opdbus.parent_principal_id")
        && sled.genesis.as_deref() == Some(genesis)
        && op_identity::session::derive_principal_id(&sled.wireguard_pubkey) == principal
        && op_identity::session::derive_session_id(&sled.wireguard_pubkey) == sled.session_id
        && config.get("user.opdbus.session_id") == Some(&sled.session_id)
        && config.get("user.opdbus.wireguard_public_key") == Some(&sled.wireguard_pubkey)
        && Uuid::parse_str(uuid).is_ok_and(|id| !id.is_nil() && id.to_string() == *uuid)
        && crate::identity_binding::identity_instance_matches(sled, instance))
        .then_some((instance.name.as_str(), uuid.as_str()))
}

/// The mount already revalidated its exact native process and authored SID1.
/// Compare the actor class and stable workspace with that *same* identity,
/// not an owner link, service role, name-only alias or browser-supplied key.
async fn read_owner(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    binding: Option<(&str, &str)>,
) -> Result<(Owner, Option<DesktopPolicy>)> {
    let claims = caller.claims();
    ensure!(
        claims.principal_id == caller.principal_id
            && claims.session_id == caller.session_id
            && claims.session_genesis == caller.session_genesis
            && claims.trace_id == caller.trace_id
            && (claims.expires_at == 0 || claims.expires_at > chrono::Utc::now().timestamp())
            && crate::identity_binding::configured_chatbot_key().as_deref()
                != Some(&claims.wireguard_pubkey)
            && crate::identity_binding::control_plane_chatbot_session_id().as_deref()
                != Some(&claims.session_id),
        "desktop owner unavailable"
    );
    let store = runtime.identity_store().clone();
    let caller = caller.for_background();
    let binding = binding.map(|(name, uuid)| (name.to_owned(), uuid.to_owned()));
    tokio::task::spawn_blocking(move || {
        // ContainerAuthority already verified the authored SID1 against SHM.
        // Look up that exact durable revision; never rescan the registry for
        // admission, capacity accounting or release.
        let revision = store.read_identity_revision(&caller.session_id)?;
        let record = revision.record.context("desktop identity not committed")?;
        ensure!(
            &op_identity::sealed_id::SealedId::from_inline_ref(&record.sealed_id)
                .map_err(|_| anyhow::anyhow!("desktop identity is unavailable"))? == caller.claims(),
            "desktop identity term changed"
        );
        let sled = crate::runtime_identity::record_to_sled(&record, revision.genesis.as_ref())?;
        let (name, uuid) = human_workspace(&sled, &caller.principal_id, &caller.session_genesis)
            .context("desktop requires an active human workspace")?;
        ensure!(
            caller.session_id == sled.session_id
                && caller.claims().wireguard_pubkey == sled.wireguard_pubkey
                && caller.claims().expires_at == sled.expires_at.unwrap_or(0)
                && caller.trace_id == sled.trace_id
                && binding.as_ref().is_none_or(|(guest, native)| native == uuid && guest == name),
            "desktop binding changed"
        );
        let owner = Owner {
            session_id: caller.session_id,
            principal_id: caller.principal_id,
            session_genesis: caller.session_genesis,
            native_uuid: uuid.to_owned(),
        };
        let policy = store.read_desktop_policy(&owner)?;
        Ok((owner, policy))
    }).await?
}

fn admit_policy(policy: Option<&DesktopPolicy>) -> Result<&DesktopPolicy, DesktopRefusal> {
    let policy = policy.ok_or(DesktopRefusal::Unavailable)?;
    if policy.mode != DesktopMode::OnDemand || policy.stop_pending {
        return Err(DesktopRefusal::Off);
    }
    Ok(policy)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Rights {
    start: bool,
    control: bool,
}

impl Rights {
    // Revalidation may only remove rights. A new grant needs a new open.
    fn restrict(&mut self, current: Self) {
        self.start &= current.start;
        self.control &= current.control;
    }
}

async fn authorized(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    binding: &DesktopBinding,
) -> Result<(Owner, DesktopPolicy, Rights), DesktopRefusal> {
    let denied = |_| DesktopRefusal::Denied;
    // current_grants revalidates the prepared caller's DesktopAuthority,
    // including the carrier grant, mount and exact login generation.
    let grants = runtime.current_grants(caller).await.map_err(|_| DesktopRefusal::Denied)?;
    let (pinned, declaration) = runtime.pinned_method_document(PLUGIN_NAME, "open")
        .map_err(|_| DesktopRefusal::Denied)?;
    crate::method_contract_admission::admit_compiled_state_contract(&pinned, PLUGIN_NAME)
        .map_err(denied)?;
    if declaration.required_capability.as_deref() != Some(VIEW_CAPABILITY)
        || ![VIEW_CAPABILITY, START_CAPABILITY, CONTROL_CAPABILITY].iter().all(|cap| {
            pinned.schema.capabilities.get(*cap).is_some_and(|decl| decl.id == *cap)
        })
    {
        return Err(DesktopRefusal::Denied);
    }
    if !grants.contains(VIEW_CAPABILITY) {
        return Err(DesktopRefusal::Denied);
    }
    let (owner, policy) = read_owner(runtime, caller, Some((binding.native_name(), binding.native_uuid())))
        .await.map_err(denied)?;
    if !binding.live() || binding.generation() == 0 || binding.expires_at() <= chrono::Utc::now().timestamp() {
        return Err(DesktopRefusal::Denied);
    }
    admit_policy(policy.as_ref())?;
    let start = grants.contains(START_CAPABILITY) && crate::desktop_authority::start_bound(&owner);
    Ok((owner, policy.ok_or(DesktopRefusal::Unavailable)?, Rights {
        start,
        control: grants.contains(CONTROL_CAPABILITY),
    }))
}

fn state_of(policy: Option<&DesktopPolicy>, attached: bool) -> BrowserDesktopState {
    let Some(policy) = policy else {
        return BrowserDesktopState { mode: DesktopMode::Off, revision: 0, phase: DesktopPhase::Unknown };
    };
    let phase = if policy.stop_pending {
        DesktopPhase::StopPending
    } else {
        match policy.generation {
            Some(_) if attached => DesktopPhase::Attached,
            Some(DesktopGeneration::Starting(_)) => DesktopPhase::Starting,
            Some(DesktopGeneration::Running(_)) => DesktopPhase::Running,
            None => DesktopPhase::Inactive,
        }
    };
    BrowserDesktopState { mode: policy.mode, revision: policy.revision, phase }
}

pub(crate) struct Reader {
    claimed: bool,
    pub(crate) owner: Owner,
    pub(crate) hash: String,
    pub(crate) state: BrowserDesktopState,
}

/// Disclosure is by the human's own mounted authority. A renderer grant is
/// neither necessary nor sufficient. A missing row is not an implicit grant.
pub(crate) async fn reader(
    runtime: &Runtime, caller: &VerifiedCaller, mounted_native: Option<&str>,
) -> Result<Reader> {
    let grants = runtime.current_grants(caller).await?;
    let (method, cap) = if grants.contains(CONFIGURE_CAPABILITY) {
        ("set_mode", CONFIGURE_CAPABILITY)
    } else {
        ensure!(grants.contains(VIEW_CAPABILITY), "desktop read denied");
        ("open", VIEW_CAPABILITY)
    };
    let (pinned, declaration) = runtime.pinned_method_document(PLUGIN_NAME, method)?;
    crate::method_contract_admission::admit_compiled_state_contract(&pinned, PLUGIN_NAME)?;
    ensure!(declaration.required_capability.as_deref() == Some(cap), "desktop seal changed");
    let capacity = runtime.desktop().context("desktop unavailable")?;
    // A viewer commits its guest generation and updates resident accounting
    // under this lock. Never sample one side of that transition and mistake
    // it for a revoked subscription. Do not retain the lock across delivery.
    let _publication = match mounted_native {
        Some(native) => capacity.publication(Key::for_workspace(&caller.principal_id, native)?).await?,
        None => None,
    };
    let (owner, policy) = read_owner(runtime, caller, None).await?;
    let view = capacity.mode_view(
        Key::for_owner(&owner)?, policy.as_ref().and_then(|p| p.generation.as_ref()),
    )?;
    Ok(Reader {
        claimed: view.is_some(),
        owner,
        hash: pinned.schema_hash,
        state: state_of(policy.as_ref(), view == Some(true)),
    })
}

/// Couple first hydration to a real retained self-read. Never publish from
/// startup, catalog traversal, an unrelated principal, or the renderer.
pub(crate) async fn initial_projection(ctx: &BackendContext<'_>) -> Option<BackendProjection> {
    let reader = reader(ctx.runtime, ctx.caller, None).await.ok()?;
    // Sample ownership and phase together. Re-reading just the claim after
    // detach could republish a stale Attached observation.
    if reader.claimed { return None; }
    Some(BackendProjection {
        plugin_id: PLUGIN_NAME.into(),
        object_path: op_plugins::canonical::plugin_path(PLUGIN_NAME),
        schema_hash: reader.hash,
        scope: ctx.caller.private_scope(),
        state: BackendStateUpdate::Replace(serde_json::to_value(reader.state).ok()?),
    })
}

pub(crate) struct Release {
    owner: Owner,
    policy: DesktopPolicy,
}

impl Release {
    pub(crate) fn into_update(self, caller: &VerifiedCaller) -> Result<BackendStateUpdate, RuntimeError> {
        if self.owner.principal_id != caller.principal_id || self.owner.session_id != caller.session_id
            || self.owner.session_genesis != caller.session_genesis
        {
            return Err(RuntimeError::denied("desktop release owner changed"));
        }
        Ok(BackendStateUpdate::Replace(serde_json::to_value(state_of(Some(&self.policy), false))?))
    }
}

fn permits(
    phase: GuardPhase,
    rights: Rights,
    right: DesktopRight,
    current: u64,
    requested: u64,
) -> bool {
    requested == current && match right {
        DesktopRight::Capture | DesktopRight::Deliver => matches!(phase, GuardPhase::ActiveControl | GuardPhase::ActiveView),
        DesktopRight::Input => rights.control && phase == GuardPhase::ActiveControl,
    }
}

fn matches_job(generation: Option<&DesktopGeneration>, job: Uuid) -> bool {
    matches!(generation, Some(DesktopGeneration::Starting(id)) if Uuid::parse_str(id).is_ok_and(|id| id == job))
}

type Admission<T> = Result<T, DesktopRefusal>;
const PREPARE: Duration = Duration::from_secs(10);
const OFFER: Duration = Duration::from_secs(5);
const OPEN_WINDOW: Duration = Duration::from_secs(30);

/// A bounded place in the root queue, NOT permission to contact the guest.
/// The completion sender is owned solely by Runtime::call's tracker path.
pub(crate) struct Open {
    binding: DesktopBinding,
    capacity: Arc<Capacity>,
    owner: Owner,
    policy: DesktopPolicy,
    rights: Rights,
    _pending: OwnedSemaphorePermit,
    submitted: bool,
    completed: bool,
    completion: Option<oneshot::Sender<()>>,
}

impl Drop for Open {
    fn drop(&mut self) {
        if !self.completed {
            self.binding.close();
        }
    }
}

impl Open {
    pub(crate) async fn begin(
        runtime: &Runtime,
        caller: &VerifiedCaller,
        binding: DesktopBinding,
    ) -> Result<Self, RuntimeError> {
        let refuse = |reason| {
            binding.refuse(reason);
            RuntimeError::denied("desktop request refused")
        };
        let (owner, policy, rights) = authorized(runtime, caller, &binding).await.map_err(refuse)?;
        let capacity = runtime.desktop().ok_or_else(|| refuse(DesktopRefusal::Unavailable))?;
        let pending = capacity.pending().map_err(refuse)?;
        Ok(Self {
            binding, capacity: capacity.clone(), owner, policy, rights, _pending: pending,
            submitted: false, completed: false, completion: None,
        })
    }

    pub(crate) async fn closed(&self) {
        self.binding.closed().await;
    }

    pub(crate) async fn prepare(
        &mut self,
        ctx: &BackendContext<'_>,
        args: &serde_json::Value,
    ) -> Result<BackendOutcome, RuntimeError> {
        if OpenDesktopInput::deserialize(args).is_err() || self.binding.operation_id() != ctx.operation_id {
            self.binding.refuse(DesktopRefusal::Denied);
            return Err(RuntimeError::unsupported_before_effect("desktop binding mismatch"));
        }
        let result = tokio::time::timeout(PREPARE, self.exchange(ctx)).await
            .unwrap_or(Err(DesktopRefusal::Unavailable));
        let (session, disposition) = result.map_err(|reason| {
            tracing::warn!(?reason, submitted = self.submitted, "desktop preparation refused");
            self.binding.refuse(reason);
            if self.submitted {
                RuntimeError::unknown(anyhow::anyhow!("desktop job outcome unknown"))
            } else {
                RuntimeError::unsupported_before_effect("desktop preparation refused")
            }
        })?;
        let state = state_of(Some(&session.policy), false);
        let access = if session.rights.control { DesktopAccess::ControlPermitted } else { DesktopAccess::View };
        let (complete, tracked) = oneshot::channel();
        self.completion = Some(complete);
        tokio::spawn(session.monitor(tracked, disposition));
        Ok(BackendOutcome {
            result: serde_json::to_value(OpenDesktopOutput { disposition, access })?,
            state: BackendStateUpdate::Replace(serde_json::to_value(state)?),
            scope: ctx.caller.private_scope(),
            additional: Vec::new(),
            guard: None,
        })
    }

    async fn exchange(&mut self, ctx: &BackendContext<'_>) -> Admission<(Session, OpenDisposition)> {
        // Bound the entire handoff from the start of Prepare. The guest
        // still needs to read and verify the mounted receipt after fsync.
        let open_deadline = tokio::time::Instant::now() + OPEN_WINDOW;
        let key = Key::for_owner(&self.owner).map_err(|_| DesktopRefusal::Denied)?;
        let claim = self.capacity.claim(key, ctx.operation_id)?;
        let mut authority = Authority::arm(ctx.runtime, ctx.caller, &self.binding, claim.revocation())
            .map_err(|_| DesktopRefusal::Unavailable)?;
        if self.rights.start && !authority.watch_start_binding() {
            self.rights.start = false;
        }
        let mut session = Session {
            open_deadline,
            runtime: ctx.runtime.clone(),
            caller: ctx.caller.for_background(),
            binding: self.binding.clone(),
            capacity: self.capacity.clone(),
            owner: self.owner.clone(),
            policy: self.policy.clone(),
            rights: self.rights,
            authority,
            claim,
            ready: None,
            attached_state: None,
        };
        session.refresh().await?;
        session.decide(|binding| binding.prepare().is_ok())?;
        loop {
            let request = tokio::select! {
                biased;
                _ = session.binding.closed() => return Err(DesktopRefusal::Denied),
                changed = session.authority.changed() => {
                    changed.map_err(|_| DesktopRefusal::Denied)?;
                    session.refresh().await?;
                    if self.submitted && !session.rights.start { return Err(DesktopRefusal::Denied); }
                    continue;
                }
                next = session.binding.request() => next.ok_or(DesktopRefusal::Unavailable)?,
            };
            let disposition = match request.command {
                DesktopCommand::NeedStart(job) => {
                    if self.submitted {
                        return Err(DesktopRefusal::Unavailable);
                    }
                    session.refresh().await?;
                    if !session.rights.start { return Err(DesktopRefusal::Denied); }
                    // A new guest job cannot discard a host-accounted generation.
                    if session.policy.generation.is_some() {
                        return Err(DesktopRefusal::Unavailable);
                    }
                    session.observe(DesktopGeneration::Starting(job.to_string())).await?;
                    // Commit the charge before the guest can submit this one
                    // job. A lost reply never justifies a second start.
                    None
                }
                DesktopCommand::Report(DesktopReport::StartAccepted(job))
                    if self.submitted && matches_job(session.policy.generation.as_ref(), job) =>
                {
                    Some(OpenDisposition::StartAccepted)
                }
                DesktopCommand::Report(DesktopReport::Existing(generation)) if !self.submitted => {
                    let running = DesktopGeneration::Running(generation.to_string());
                    match session.policy.generation.as_ref() {
                        None => session.observe(running).await?,
                        Some(current) if current == &running => {}
                        Some(DesktopGeneration::Starting(_)) => {
                            // A lost confirmation can leave a start charged even
                            // after XFCE is live. Existing is a fresh guest proof
                            // for this viewer only. It cannot settle the old job,
                            // authorize another start or establish a logout target.
                            let init = session.binding.host_init().map_err(|_| DesktopRefusal::Unavailable)?;
                            if session.policy.host_init.as_ref() != Some(&init) {
                                return Err(DesktopRefusal::Unavailable);
                            }
                            tracing::info!("verified existing desktop with an outstanding start");
                        }
                        _ => return Err(DesktopRefusal::Unavailable),
                    }
                    Some(OpenDisposition::Existing)
                }
                DesktopCommand::Report(DesktopReport::Busy) => return Err(DesktopRefusal::Busy),
                DesktopCommand::Report(DesktopReport::Unavailable) => return Err(DesktopRefusal::Unavailable),
                _ => return Err(DesktopRefusal::Denied),
            };
            session.clean().await?;
            if (self.submitted || disposition.is_none()) && !session.rights.start {
                return Err(DesktopRefusal::Denied);
            }
            session.decide(|_| request.respond(DesktopDecision::Allowed))?;
            if let Some(disposition) = disposition {
                return Ok((session, disposition));
            }
            self.submitted = true;
        }
    }

    /// Called only after postflight verified this operation's terminal proof
    /// and the execution tracker durably committed Completed.
    pub(crate) fn completed(mut self) {
        if let Some(sender) = self.completion.take() {
            self.completed = sender.send(()).is_ok();
        }
    }
}

/// On task cancellation the guard must close before the claim can drop.
/// Never use this guard during preparation: a typed refusal must win there.
struct CloseGuard(DesktopBinding);

impl Drop for CloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

struct Session {
    open_deadline: tokio::time::Instant,
    runtime: Runtime,
    caller: VerifiedCaller,
    binding: DesktopBinding,
    capacity: Arc<Capacity>,
    owner: Owner,
    policy: DesktopPolicy,
    rights: Rights,
    authority: Authority,
    claim: Claim,
    ready: Option<Uuid>,
    attached_state: Option<serde_json::Value>,
}

impl Session {
    async fn observe(&mut self, next: DesktopGeneration) -> Admission<()> {
        let publication = self.claim.publication().await;
        self.policy = self.capacity.observe_generation(
            publication, self.runtime.identity_store().clone(), &self.owner, self.policy.revision,
            self.policy.generation.clone(), next, self.binding.host_init().map_err(|_| DesktopRefusal::Unavailable)?,
        ).await?;
        Ok(())
    }

    async fn refresh(&mut self) -> Admission<()> {
        // Coalescing changes before a read is safe; a concurrent change
        // during the proof is not. Fail closed rather than retry stale input.
        self.authority.dirty().map_err(|_| DesktopRefusal::Denied)?;
        let (owner, policy, rights) = tokio::time::timeout(
            PREPARE, authorized(&self.runtime, &self.caller, &self.binding),
        ).await.map_err(|_| DesktopRefusal::Unavailable)??;
        if owner != self.owner || policy != self.policy || !self.claim.current()
            || self.authority.dirty().map_err(|_| DesktopRefusal::Denied)?
        {
            return Err(DesktopRefusal::Denied);
        }
        if self.rights.control && !rights.control && self.binding.status().phase == GuardPhase::ActiveControl {
            self.binding.downgrade();
        }
        self.rights.restrict(rights);
        Ok(())
    }

    async fn clean(&mut self) -> Admission<()> {
        if self.authority.dirty().map_err(|_| DesktopRefusal::Denied)? {
            self.refresh().await?;
        }
        Ok(())
    }

    fn decide(&mut self, decision: impl FnOnce(&DesktopBinding) -> bool) -> Admission<()> {
        let allowed = self.claim.decide(self.policy.generation.as_ref(), || {
            self.binding.live() && matches!(self.authority.dirty(), Ok(false)) && decision(&self.binding)
        });
        if allowed == Some(true) { Ok(()) } else { Err(DesktopRefusal::Denied) }
    }

    async fn await_handoff<T>(&mut self, next: impl std::future::Future<Output = Option<T>>) -> Admission<T> {
        tokio::pin!(next);
        loop {
            tokio::select! {
                biased;
                _ = self.binding.closed() => return Err(DesktopRefusal::Denied),
                changed = self.authority.changed() => {
                    changed.map_err(|_| DesktopRefusal::Denied)?;
                    self.refresh().await?;
                }
                result = &mut next => return result.ok_or(DesktopRefusal::Denied),
            }
        }
    }

    async fn activate(&mut self, tracked: oneshot::Receiver<()>, disposition: OpenDisposition) -> Admission<()> {
        let binding = self.binding.clone();
        // Keep the original bound while the host completes the tracker and
        // checks receipt disclosure. The door cannot confirm during this work.
        let offered = tokio::time::timeout(OFFER, self.await_handoff(async {
            tracked.await.ok()?;
            binding.receipt_offered().await
        })).await.map_err(|_| {
            tracing::warn!("desktop handoff timed out before the runtime offered its receipt");
            DesktopRefusal::Unavailable
        })??;

        let deadline = self.open_deadline;
        let mut stage = "guest confirmation";
        tokio::time::timeout_at(deadline, async {
            self.await_handoff(async { binding.confirmed().await.then_some(()) }).await?;
            tracing::info!(elapsed_ms = offered.elapsed().as_millis() as u64, "desktop receipt confirmed");
            stage = "authority refresh";
            self.refresh().await?;
            if tokio::time::Instant::now() >= deadline {
                return Err(DesktopRefusal::Unavailable);
            }
            let control = self.rights.control;
            self.decide(|binding| binding.activate(control).is_ok())?;
            if disposition == OpenDisposition::Existing {
                stage = "attachment publication";
                self.publish_attachment().await?;
            }
            Ok(())
        }).await.map_err(|_| {
            tracing::warn!(stage, elapsed_ms = offered.elapsed().as_millis() as u64, "desktop activation timed out");
            DesktopRefusal::Unavailable
        })?
    }

    async fn publish_attachment(&mut self) -> Admission<()> {
        let _publication = self.claim.publication().await;
        if !self.claim.mark_attached(true) { return Err(DesktopRefusal::Denied); }
        let state = serde_json::to_value(state_of(Some(&self.policy), true))
            .map_err(|_| DesktopRefusal::Unavailable)?;
        // Push only on change: republishing the identical attachment woke
        // every subscriber of this scope, including this session's own
        // authority, which then refreshed and published again.
        if self.attached_state.as_ref() != Some(&state) {
            self.runtime.publish_backend_state(
                &self.caller, PLUGIN_NAME, BackendStateUpdate::Replace(state.clone()), self.caller.private_scope(),
            ).await.map_err(|_| DesktopRefusal::Unavailable)?;
            self.attached_state = Some(state);
        }
        self.clean().await
    }

    async fn active(&mut self) -> Admission<()> {
        loop {
            let request = tokio::select! {
                biased;
                _ = self.binding.closed() => return Ok(()),
                changed = self.authority.changed() => {
                    changed.map_err(|_| DesktopRefusal::Denied)?;
                    self.refresh().await?;
                    continue;
                }
                next = self.binding.request() => next.ok_or(DesktopRefusal::Denied)?,
            };
            self.clean().await?;
            let decision = match request.command {
                DesktopCommand::Ready { job, generation }
                    if self.attached_state.is_none() && matches_job(self.policy.generation.as_ref(), job) =>
                {
                    self.ready = Some(generation);
                    self.observe(DesktopGeneration::Running(generation.to_string())).await?;
                    self.publish_attachment().await?;
                    self.ready = None;
                    DesktopDecision::Allowed
                }
                DesktopCommand::ReserveBytes(bytes) => {
                    if !self.claim.reserve_bytes(bytes) {
                        request.respond(DesktopDecision::Busy);
                        return Err(DesktopRefusal::Busy);
                    }
                    DesktopDecision::Allowed
                }
                DesktopCommand::Check(right, revision) if self.attached_state.is_some() => {
                    let current = self.binding.status();
                    if permits(current.phase, self.rights, right, current.revision, revision) {
                        DesktopDecision::Allowed
                    } else {
                        DesktopDecision::Denied
                    }
                }
                _ => return Err(DesktopRefusal::Denied),
            };
            // A replacement may race the final decision. Hold the request
            // until the new proof is installed; stale control revisions are
            // refused by the guard without tearing down valid capture.
            let pending = self.claim.decide(self.policy.generation.as_ref(), || {
                if !self.binding.live() { return Err(DesktopRefusal::Denied); }
                if self.authority.dirty().map_err(|_| DesktopRefusal::Denied)? {
                    return Ok(Some(request));
                }
                if !request.respond(decision) { return Err(DesktopRefusal::Denied); }
                Ok(None)
            }).ok_or(DesktopRefusal::Denied)??;
            if let Some(request) = pending {
                self.refresh().await?;
                self.decide(|_| request.respond(decision))?;
            }
        }
    }

    async fn monitor(mut self, tracked: oneshot::Receiver<()>, disposition: OpenDisposition) {
        let guard = CloseGuard(self.binding.clone());
        let mut revoked = self.claim.revocation();
        if !*revoked.borrow() {
            tokio::select! {
                biased;
                _ = revoked.changed() => {}
                _ = guard.0.closed() => {}
                _ = async {
                    match self.activate(tracked, disposition).await {
                        Ok(()) => { let _ = self.active().await; }
                        Err(reason) => tracing::warn!(?reason, "desktop activation did not finish"),
                    }
                } => {}
            }
        }
        drop(guard);
        // Keep the claim until the last observation is committed. Never
        // overwrite an intervening policy/generation or follow a replacement.
        let _publication = self.claim.publication().await;
        if self.claim.mark_attached(false) || self.ready.is_some() {
            let owner = self.owner.clone();
            let store = self.runtime.identity_store().clone();
            // The async observer can lose its viewer while the exact Ready
            // CAS still commits on the blocking owner. Do not lose that
            // transition or project a later stop/replacement as this viewer.
            if let Some(id) = self.ready {
                self.policy.generation = Some(DesktopGeneration::Running(id.to_string()));
            }
            if let Ok(Ok(Some(policy))) = tokio::task::spawn_blocking(move || store.read_desktop_policy(&owner)).await
                && policy == self.policy
            {
                let _ = self.runtime.publish_desktop_release(&self.caller, Release { owner: self.owner, policy });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_guard_decisions_cannot_authorize_after_a_control_downgrade() {
        let mut rights = Rights { start: false, control: true };
        rights.restrict(Rights { start: true, control: false });
        rights.restrict(Rights { start: true, control: true });
        assert!(!rights.start && !rights.control);
        assert!(!permits(GuardPhase::ActiveControl, rights, DesktopRight::Input, 4, 4));
        assert!(!permits(GuardPhase::ActiveView, rights, DesktopRight::Capture, 4, 3));
        assert!(permits(GuardPhase::ActiveView, rights, DesktopRight::Capture, 4, 4));
        assert!(!permits(GuardPhase::Prepare, rights, DesktopRight::Deliver, 4, 4));
    }

    #[test]
    fn starting_generation_is_not_a_session_or_a_reusable_acknowledgement() {
        let job = Uuid::new_v4();
        let other = Uuid::new_v4();
        let starting = DesktopGeneration::Starting(job.to_string());
        assert!(!matches_job(Some(&starting), other));
        assert!(!matches_job(Some(&DesktopGeneration::Running(job.to_string())), job));
        assert!(matches_job(Some(&starting), job));
        assert!(!matches_job(None, job));
    }

    #[test]
    fn disclosing_policy_never_includes_a_guest_generation_or_authority() {
        let policy = DesktopPolicy {
            mode: DesktopMode::OnDemand, revision: 12, stop_pending: false, host_init: None,
            generation: Some(DesktopGeneration::Running(Uuid::new_v4().to_string())),
        };
        let value = serde_json::to_value(state_of(Some(&policy), false)).unwrap();
        assert_eq!(value, serde_json::json!({"mode":"on_demand","revision":12,"phase":"running"}));
        assert_eq!(state_of(None, false).phase, DesktopPhase::Unknown);
        assert_eq!(state_of(Some(&policy), true).phase, DesktopPhase::Attached);
    }
    use serde_json::json;

    fn human() -> ContainerIdentitySled {
        let key = "workspace-key";
        let session = op_identity::session::derive_session_id(key);
        serde_json::from_value(json!({
            "session_id": session, "wireguard_pubkey": key, "principal_kind":"human",
            "genesis":"anchor", "active":true, "arrival_timestamp":1, "chain_head_at_arrival":"head",
            "instance":{"name":"workspace", "type":"container", "status":"Running", "config":{
                "volatile.uuid":"00000000-0000-4000-8000-000000000001",
                "user.opdbus.session_id":session,"user.opdbus.wireguard_public_key":key
            }}
        })).unwrap()
    }

    #[test]
    fn a_matching_key_is_not_enough_to_claim_a_workspace() {
        let mut sled = human();
        let principal = op_identity::session::derive_principal_id(&sled.wireguard_pubkey);
        assert!(human_workspace(&sled, &principal, "anchor").is_some());
        assert!(human_workspace(&sled, "another", "anchor").is_none());
        assert!(human_workspace(&sled, &principal, "previous").is_none());
        sled.active = false;
        assert!(human_workspace(&sled, &principal, "anchor").is_none());
        sled.active = true;
        sled.principal_kind = Some("service".into());
        assert!(human_workspace(&sled, &principal, "anchor").is_none());
        sled.principal_kind = Some("human".into());
        sled.org_relation = Some(serde_json::from_value(json!({
            "kind":"subsidiary", "name":"workspace", "parent":"foreign"
        })).unwrap());
        assert!(human_workspace(&sled, &principal, "anchor").is_none());
        sled.org_relation = None;
        sled.instance = None;
        assert!(human_workspace(&sled, &principal, "anchor").is_none());
    }

    #[test]
    fn native_label_cannot_substitute_for_committed_metadata() {
        let mut sled = human();
        let principal = op_identity::session::derive_principal_id(&sled.wireguard_pubkey);
        let native = sled.instance.as_mut().unwrap();
        native.name = sled.session_id.clone();
        native.config.as_mut().unwrap().remove("user.opdbus.session_id");
        assert!(human_workspace(&sled, &principal, "anchor").is_none());
    }

    #[test]
    fn disabled_or_unconfigured_policy_cannot_reach_preparation() {
        assert!(matches!(admit_policy(None), Err(DesktopRefusal::Unavailable)));
        let mut policy = DesktopPolicy { mode: DesktopMode::Off, revision: 1, generation: None, stop_pending: false, host_init: None };
        assert!(matches!(admit_policy(Some(&policy)), Err(DesktopRefusal::Off)));
        policy.mode = DesktopMode::OnDemand;
        policy.stop_pending = true;
        assert!(admit_policy(Some(&policy)).is_err());
        policy.stop_pending = false;
        assert!(admit_policy(Some(&policy)).is_ok());
    }
}
