//! Direct, private, mounted browser_desktop.set_mode. Confirmation is an
//! ephemeral decision, never the source of the workspace or stop target.

use std::{collections::HashMap, sync::Arc, time::{Duration, Instant}};

use _3tched_fs::mounted::{StopResult, StopTarget, stop};
use anyhow::{Context as _, Result, ensure};
use op_cozo_store::{CozoGraphShuttle, DesktopBinding as Owner, DesktopGeneration, DesktopMode, DesktopPolicy};
use op_plugins::state_plugins::browser_desktop::{
    BrowserDesktopState, CONFIGURE_CAPABILITY, PLUGIN_NAME, SetModeInput, SetModeOutput, StopConfirmation,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::OwnedMutexGuard;
use uuid::Uuid;

use crate::{
    core::{BackendStateUpdate, StateScope},
    desktop_authority::Authority,
    desktop_capacity::{Capacity, Key},
    runtime::{BackendContext, BackendOutcome, RuntimeError},
};

pub(crate) fn is_settings(plugin: &str, method: &str) -> bool {
    plugin == PLUGIN_NAME && method == "set_mode"
}

// The execution proof still binds the actual input digest. Do not copy the
// presented ticket into a mutation, sled entry or generated description.
pub(crate) fn audit_arguments(input: &Value) -> Value {
    json!({"mode": input["mode"], "expected_revision": input["expected_revision"]})
}

const LIFETIME: Duration = Duration::from_secs(60);
const MAX_WARNINGS: usize = 128;

// Only Off can issue or consume one. Bind the exact SID1 bytes and current
// registered mount in addition to the human, guest and charged generation.
#[derive(Clone, PartialEq, Eq)]
struct Target {
    owner: Owner,
    credential: blake3::Hash,
    mount: Uuid,
    revision: u64,
    generation: DesktopGeneration,
}

struct Warning {
    target: Target,
    digest: blake3::Hash,
    expires: Instant,
}

#[derive(Default)]
pub(crate) struct Confirmations(HashMap<Key, Warning>);

impl Confirmations {
    fn issue(&mut self, target: Target, now: Instant) -> Result<StopConfirmation> {
        let key = Key::for_owner(&target.owner)?;
        self.0.retain(|_, warning| warning.expires > now);
        ensure!(self.0.len() < MAX_WARNINGS || self.0.contains_key(&key), "confirmation capacity reached");
        let value = Uuid::new_v4().simple().to_string();
        self.0.insert(key, Warning {
            target, digest: blake3::hash(value.as_bytes()), expires: now + LIFETIME,
        });
        Ok(StopConfirmation(value))
    }

    fn consume(&mut self, target: &Target, value: &StopConfirmation, now: Instant) -> Result<()> {
        let key = Key::for_owner(&target.owner)?;
        let digest = blake3::hash(value.0.as_bytes());
        ensure!(self.0.get(&key).is_some_and(|warning| warning.digest == digest), "invalid confirmation");
        // A matching answer is spent even if the target moved or the write
        // loses its acknowledgement. No replay can confirm a successor.
        let warning = self.0.remove(&key).context("missing confirmation")?;
        ensure!(warning.expires > now && warning.target == *target, "stale confirmation");
        Ok(())
    }
}

enum Decision<'a> {
    Unchanged,
    Warn(&'a DesktopGeneration),
    Confirm(&'a DesktopGeneration),
    Write { pending: bool },
}

fn decision<'a>(input: &SetModeInput, current: Option<&'a DesktopPolicy>) -> Result<Decision<'a>> {
    // Asking again for the mode already saved writes nothing and returns the
    // saved state with its real revision, so a page that has not seen the
    // state yet can learn it. Every change and every confirmation still needs
    // the current revision.
    if input.confirmation.is_none() && current.is_some_and(|p| p.mode == input.mode) {
        return Ok(Decision::Unchanged);
    }
    ensure!(input.expected_revision == current.map_or(0, |p| p.revision), "stale desktop revision");
    let generation = current.and_then(|policy| policy.generation.as_ref());
    if input.confirmation.is_some() {
        ensure!(input.mode == DesktopMode::Off
            && current.is_some_and(|p| p.mode == DesktopMode::OnDemand && !p.stop_pending),
            "not a shutdown decision");
        return Ok(Decision::Confirm(generation.context("shutdown target changed")?));
    }
    if let Some(policy) = current {
        if input.mode == policy.mode {
            // A retry preserves the prior intent. No retarget and no claim
            // of completion, even if the last attached viewer has gone.
            return Ok(Decision::Unchanged);
        }
        ensure!(!policy.stop_pending, "shutdown unresolved");
    }
    if input.mode == DesktopMode::Off && let Some(generation) = generation {
        return Ok(Decision::Warn(generation));
    }
    // No recorded generation is not proof of guest absence. A pending stop
    // without a target can be resolved only by positive absence evidence.
    Ok(Decision::Write { pending: input.mode == DesktopMode::Off })
}

fn encode(state: BrowserDesktopState, confirmation: Option<StopConfirmation>) -> Result<(Value, Value)> {
    let projection = serde_json::to_value(&state)?;
    let result = serde_json::to_value(SetModeOutput { state, confirmation })?;
    Ok((result, projection))
}

struct Settings {
    capacity: Arc<Capacity>,
    key: Key,
    owner: Owner,
    credential: String,
    mount: Uuid,
    operation: Uuid,
    policy: Option<DesktopPolicy>,
    authority: Authority,
    publication: Option<OwnedMutexGuard<()>>,
}

impl Settings {
    async fn admit(ctx: &BackendContext<'_>) -> Result<Self> {
        let caller = ctx.caller;
        let runtime = ctx.runtime;
        let mount = caller.settings_mount(ctx.operation_id)?;
        let capacity = runtime.desktop().context("desktop accounting unavailable")?.clone();
        let key = Key::for_workspace(&caller.principal_id, mount.native().1)?;
        let publication = capacity.publication(key).await?;
        let authority = Authority::settings(runtime, caller, mount)?;
        let (pinned, declaration) = runtime.pinned_method_document(PLUGIN_NAME, "set_mode")?;
        crate::method_contract_admission::admit_compiled_state_contract(&pinned, PLUGIN_NAME)?;
        ensure!(pinned.schema_hash == ctx.checkpoint_target.schema_hash
            && declaration.required_capability.as_deref() == Some(CONFIGURE_CAPABILITY)
            && pinned.schema.capabilities.get(CONFIGURE_CAPABILITY)
                .is_some_and(|capability| capability.id == CONFIGURE_CAPABILITY), "settings seal changed");
        runtime.require_capability(caller, CONFIGURE_CAPABILITY).await?;
        let (owner, policy) = super::read_owner(runtime, caller, Some(mount.native())).await?;
        let credential = caller.sealed_identity.as_ref().context("missing authored SID1")?;
        Ok(Self {
            capacity, key, owner, credential: credential.clone(), mount: mount.key(),
            operation: ctx.operation_id, policy, authority, publication,
        })
    }

    fn target(&self, generation: &DesktopGeneration, revision: u64) -> Target {
        Target {
            owner: self.owner.clone(), credential: blake3::hash(self.credential.as_bytes()),
            mount: self.mount, revision, generation: generation.clone(),
        }
    }

    // One detached blocking owner holds the per-workspace publication lock
    // and finishes the accounting decision even if the async caller goes away.
    fn apply(mut self, store: &CozoGraphShuttle, input: SetModeInput, scope: StateScope)
        -> Result<BackendOutcome, RuntimeError>
    {
        let mut gate = StopGate { mount: self.mount, operation: self.operation, done: false };
        let refused = || RuntimeError::unsupported_before_effect("desktop settings refused");
        let generation = self.policy.as_ref().and_then(|policy| policy.generation.as_ref());
        let attached = self.capacity.mode_view(self.key, generation).map_err(|_| refused())? == Some(true);
        let action = decision(&input, self.policy.as_ref()).map_err(|_| refused())?;
        let mut reply = None;
        let write = {
            let mut warnings = self.capacity.confirmations.lock().map_err(|_| refused())?;
            if !matches!(self.authority.dirty(), Ok(false)) { return Err(refused()); }
            let now = Instant::now();
            match action {
                Decision::Unchanged => {
                    warnings.0.remove(&self.key);
                    None
                }
                Decision::Warn(id) => {
                    reply = Some(warnings.issue(self.target(id, input.expected_revision), now)
                        .map_err(|_| refused())?);
                    None
                }
                Decision::Confirm(id) => {
                    let token = input.confirmation.as_ref().ok_or_else(refused)?;
                    warnings.consume(&self.target(id, input.expected_revision), token, now)
                        .map_err(|_| refused())?;
                    Some(true)
                }
                Decision::Write { pending } => {
                    warnings.0.remove(&self.key);
                    Some(pending)
                }
            }
        };
        let state = if let Some(pending) = write {
            self.capacity.begin_mode(self.key, generation).map_err(|_| refused())?;
            let result = store.set_desktop_mode(&self.owner, &self.credential, input.expected_revision,
                input.mode, generation.cloned(), pending);
            match result {
                Ok(updated) => {
                    self.capacity.finish_mode(self.key, generation);
                    super::state_of(Some(&updated), false)
                }
                Err(error) => {
                    // A barrier failure may follow a committed CAS. Publish
                    // only authoritative readback and never turn it into an
                    // acknowledgement. An uncertain enable stays fenced.
                    let mut failure = RuntimeError::unknown(error.into());
                    if let Ok(actual) = store.read_desktop_policy(&self.owner) {
                        if actual == self.policy || actual.as_ref().is_some_and(|p|
                            p.mode == DesktopMode::Off && p.generation.as_ref() == generation)
                        {
                            self.capacity.finish_mode(self.key, generation);
                        }
                        let observed = super::state_of(actual.as_ref(), false);
                        failure = failure.with_state(BackendStateUpdate::Replace(serde_json::to_value(observed)?), scope);
                    }
                    if let Some(guard) = self.publication {
                        failure = failure.with_guard(Box::new(guard));
                    }
                    return Err(failure);
                }
            }
        } else {
            super::state_of(self.policy.as_ref(), attached)
        };
        let state = self.prove_stop(store, &mut gate, state);
        let (result, projection) = encode(state, reply).map_err(RuntimeError::unknown)?;
        Ok(BackendOutcome {
            result, state: BackendStateUpdate::Replace(projection), scope, additional: Vec::new(),
            guard: self.publication.map(|guard| Box::new(guard) as Box<dyn Send + Sync>),
        })
    }

    fn prove_stop(&mut self, store: &CozoGraphShuttle, gate: &mut StopGate,
        state: BrowserDesktopState) -> BrowserDesktopState
    {
        let Ok(Some(policy)) = store.read_desktop_policy(&self.owner) else {
            gate.idle();
            return state;
        };
        let Some(target) = stop_target(&policy) else {
            gate.idle();
            return state;
        };
        self.capacity.revoke(self.key);
        let request = stop::request(self.operation, target);
        if gate.answer(&request) != StopResult::Gone { return state; }
        self.clear_stop(store, &policy).map(|cleared| super::state_of(Some(&cleared), false)).unwrap_or(state)
    }

    fn clear_stop(&mut self, store: &CozoGraphShuttle, policy: &DesktopPolicy) -> Option<DesktopPolicy> {
        let ended = policy.generation.as_ref().filter(|generation| {
            crate::desktop_capacity::retain(Some(generation), crate::desktop_capacity::ChargeEvidence::Gone(generation)).is_none()
        });
        let began = match self.capacity.begin_release(self.key, policy.generation.as_ref()) {
            Ok(began) => began,
            Err(_) => return None,
        };
        match store.reconcile_desktop_generation(
            &self.owner, policy.revision, policy.generation.as_ref(), None,
        ) {
            Ok(updated) => {
                if let Some(generation) = ended {
                    let _ = self.capacity.release_once(self.key, generation);
                }
                if began { self.capacity.finish_release(self.key, true); }
                Some(updated)
            }
            Err(_) => {
                if began { self.capacity.finish_release(self.key, false); }
                None
            }
        }
    }
}

fn stop_target(policy: &DesktopPolicy) -> Option<StopTarget> {
    if !policy.stop_pending { return None; }
    Some(match policy.generation.as_ref() {
        None => StopTarget::AbsentOnly,
        Some(DesktopGeneration::Starting(id)) => StopTarget::Starting(Uuid::parse_str(id).ok()?),
        Some(DesktopGeneration::Running(id)) => StopTarget::Running(Uuid::parse_str(id).ok()?),
    })
}

struct StopGate {
    mount: Uuid,
    operation: Uuid,
    done: bool,
}

impl StopGate {
    fn answer(&mut self, request: &[u8]) -> StopResult {
        self.done = true;
        crate::desktop_stop::exchange(self.mount, self.operation, request)
    }

    fn idle(&mut self) {
        self.answer(&[0; stop::SIZE]);
    }
}

impl Drop for StopGate {
    fn drop(&mut self) {
        if !self.done { self.idle(); }
    }
}

pub(crate) async fn set_mode(ctx: &BackendContext<'_>, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    let input = SetModeInput::deserialize(args)
        .map_err(|_| RuntimeError::unsupported_before_effect("invalid desktop settings"))?;
    let settings = Settings::admit(ctx).await
        .map_err(|_| RuntimeError::unsupported_before_effect("desktop settings unavailable"))?;
    let store = ctx.runtime.identity_store().clone();
    let scope = ctx.caller.private_scope();
    tokio::task::spawn_blocking(move || settings.apply(&store, input, scope))
        .await.map_err(|error| RuntimeError::unknown(error.into()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        Target {
            owner: Owner {
                session_id: Uuid::new_v4().to_string(),
                principal_id: Uuid::new_v4().to_string(),
                session_genesis: "original".into(),
                native_uuid: Uuid::new_v4().to_string(),
            },
            credential: blake3::hash(b"original credential"),
            mount: Uuid::new_v4(),
            revision: 3,
            generation: DesktopGeneration::Starting(Uuid::new_v4().to_string()),
        }
    }

    #[test]
    fn a_confirmation_cannot_follow_new_credentials_a_remount_or_a_ready_job() {
        let now = Instant::now();
        for replace in [
            (|t: &mut Target| t.owner.session_id = Uuid::new_v4().to_string()) as fn(&mut Target),
            |t| t.owner.principal_id = Uuid::new_v4().to_string(),
            |t| t.owner.session_genesis.push('2'),
            |t| t.owner.native_uuid = Uuid::new_v4().to_string(),
            |t| t.credential = blake3::hash(b"new credential"),
            |t| t.mount = Uuid::new_v4(),
            |t| t.revision += 1,
            |t| t.generation = DesktopGeneration::Starting(Uuid::new_v4().to_string()),
            |t| if let DesktopGeneration::Starting(id) = &t.generation {
                t.generation = DesktopGeneration::Running(id.clone());
            },
        ] {
            let mut pending = Confirmations::default();
            let mut expected = target();
            let ticket = pending.issue(expected.clone(), now).unwrap();
            replace(&mut expected);
            assert!(pending.consume(&expected, &ticket, now).is_err());
        }
    }

    #[test]
    fn a_second_warning_replaces_the_first_and_only_one_answer_can_commit() {
        let now = Instant::now();
        let mut pending = Confirmations::default();
        let expected = target();
        let first = pending.issue(expected.clone(), now).unwrap();
        let current = pending.issue(expected.clone(), now).unwrap();
        assert!(pending.consume(&expected, &first, now).is_err());
        pending.consume(&expected, &current, now).unwrap();
        assert!(pending.consume(&expected, &current, now).is_err());
        let expired = pending.issue(expected.clone(), now).unwrap();
        assert!(pending.consume(&expected, &expired, now + LIFETIME).is_err());
    }

    #[test]
    fn abandoned_warnings_have_a_hard_bound_and_expire_without_a_worker() {
        let mut pending = Confirmations::default();
        let now = Instant::now();
        for _ in 0..MAX_WARNINGS { pending.issue(target(), now).unwrap(); }
        assert!(pending.issue(target(), now).is_err());
        let fresh = target();
        let ticket = pending.issue(fresh.clone(), now + LIFETIME).unwrap();
        pending.consume(&fresh, &ticket, now + LIFETIME).unwrap();
    }

    #[test]
    fn no_retargeting_even_after_exit_and_no_implicit_enable_during_shutdown() {
        let mut policy = DesktopPolicy {
            mode: DesktopMode::OnDemand, revision: 3,
            generation: Some(target().generation), stop_pending: false,
        };
        let mut request = SetModeInput { mode: DesktopMode::Off, expected_revision: 3, confirmation: None };
        assert!(matches!(decision(&request, Some(&policy)).unwrap(), Decision::Warn(_)));
        request.confirmation = Some(StopConfirmation("private".into()));
        assert!(matches!(decision(&request, Some(&policy)).unwrap(), Decision::Confirm(_)));
        policy.generation = None;
        assert!(decision(&request, Some(&policy)).is_err());
        request.mode = DesktopMode::OnDemand;
        assert!(decision(&request, Some(&policy)).is_err());
        request.confirmation = None;
        policy.mode = DesktopMode::Off;
        policy.stop_pending = true;
        assert!(decision(&request, Some(&policy)).is_err());
        request.mode = DesktopMode::Off;
        assert!(matches!(decision(&request, Some(&policy)).unwrap(), Decision::Unchanged));
        policy.stop_pending = false;
        assert!(matches!(decision(&request, Some(&policy)).unwrap(), Decision::Unchanged));
        policy.mode = DesktopMode::OnDemand;
        assert!(matches!(decision(&request, Some(&policy)).unwrap(), Decision::Write { pending: true }));
        request.expected_revision = 0;
        assert!(decision(&request, Some(&policy)).is_err());
        request.mode = DesktopMode::OnDemand;
        assert!(matches!(decision(&request, Some(&policy)).unwrap(), Decision::Unchanged));
        request.mode = DesktopMode::Off;
        assert!(matches!(decision(&request, None).unwrap(), Decision::Write { pending: true }));
        request.mode = DesktopMode::OnDemand;
        assert!(matches!(decision(&request, None).unwrap(), Decision::Write { pending: false }));
    }

    #[test]
    fn audit_and_private_projection_never_contain_the_reply_or_presented_token() {
        let args = serde_json::json!({"mode":"off", "expected_revision":3, "confirmation":"private"});
        assert_eq!(audit_arguments(&args), serde_json::json!({"mode":"off", "expected_revision":3}));
        let state = super::super::state_of(None, false);
        let (reply, projection) = encode(state, Some(StopConfirmation("private".into()))).unwrap();
        assert_eq!(reply["confirmation"], "private");
        assert_eq!(projection, serde_json::json!({"revision":0,"mode":"off","phase":"unknown"}));
    }
}
