//! Host-wide accounting. The ledger contains only stable workspace keys,
//! reservation IDs and charges, never a permission or a display selector.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use _3tched_fs::mounted::DesktopRefusal;
use anyhow::{Result, ensure};
use op_cozo_store::{CozoGraphShuttle, DesktopBinding, DesktopGeneration, DesktopPolicy};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore, watch};
use uuid::Uuid;

// Backing, normalized image and retained delta base at 1080p, plus tile
// scratch, bounded I/O queues and the separate 512 KiB browser credit window.
// Higher resolutions must raise the absolute charge before allocating.
const INITIAL_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Key(Uuid, Uuid);

impl Key {
    pub(crate) fn for_owner(owner: &DesktopBinding) -> Result<Self> {
        Self::for_workspace(&owner.principal_id, &owner.native_uuid)
    }

    pub(crate) fn for_workspace(principal: &str, native: &str) -> Result<Self> {
        Ok(Self(Uuid::parse_str(principal)?, Uuid::parse_str(native)?))
    }
}

struct Limits {
    pending: usize,
    viewers: usize,
    encoders: usize,
    residents: usize,
    starts: usize,
    bytes: u64,
    viewer_bytes: u64,
}

impl Limits {
    fn configured() -> Result<Self> {
        Self::read(crate::container_ui::setting)
    }

    fn read(load: impl Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let setting = |name: &str, default: usize| -> Result<usize> {
            match load(name)? {
                Some(value) => Ok(value.parse::<std::num::NonZeroUsize>()?.get()),
                None => Ok(default),
            }
        };
        let limits = Self {
            pending: setting("OP_DESKTOP_PENDING", 8)?,
            viewers: setting("OP_DESKTOP_VIEWERS", 4)?,
            encoders: setting("OP_DESKTOP_ENCODERS", 4)?,
            residents: setting("OP_DESKTOP_RESIDENTS", 8)?,
            starts: setting("OP_DESKTOP_STARTS", 2)?,
            bytes: setting("OP_DESKTOP_BUFFER_BYTES", 256 * 1024 * 1024)? as u64,
            viewer_bytes: setting("OP_DESKTOP_VIEWER_BYTES", 128 * 1024 * 1024)? as u64,
        };
        ensure!(limits.pending <= Semaphore::MAX_PERMITS, "invalid pending desktop bound");
        Ok(limits)
    }
}

struct View {
    id: Uuid,
    publication: Arc<AsyncMutex<()>>,
    attached: bool,
    bytes: u64,
    revoke: watch::Sender<bool>,
}

#[derive(Default)]
struct State {
    views: HashMap<Key, View>,
    bytes: u64,
    residents: HashMap<Key, DesktopGeneration>,
    starts: usize,
    updating: HashSet<Key>,
    closed: bool,
}

impl State {
    fn begin(
        &mut self,
        limits: &Limits,
        key: Key,
        expected: Option<&DesktopGeneration>,
        next: Option<&DesktopGeneration>,
    ) -> Result<(), DesktopRefusal> {
        if self.residents.get(&key) != expected || self.updating.contains(&key) {
            return Err(DesktopRefusal::Unavailable);
        }
        if let (None, Some(generation)) = (expected, next) {
            if self.closed || self.residents.len() >= limits.residents
                || (matches!(generation, DesktopGeneration::Starting(_)) && self.starts >= limits.starts)
            {
                return Err(DesktopRefusal::Busy);
            }
            // Charge before the durable decision. Never remove an old charge
            // while a readiness or exit transition is still uncertain.
            self.replace(key, Some(generation));
        }
        self.updating.insert(key);
        Ok(())
    }

    fn replace(&mut self, key: Key, next: Option<&DesktopGeneration>) {
        if matches!(self.residents.remove(&key), Some(DesktopGeneration::Starting(_))) {
            self.starts -= 1;
        }
        if let Some(generation) = next {
            self.starts += usize::from(matches!(generation, DesktopGeneration::Starting(_)));
            self.residents.insert(key, generation.clone());
        }
    }

    fn finish(&mut self, key: Key, actual: Option<&DesktopGeneration>) {
        self.replace(key, actual);
        self.updating.remove(&key);
    }
}

/// What the guest lifecycle proved. `Unknown` is not absence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ChargeEvidence<'a> {
    Unknown,
    Gone(&'a DesktopGeneration),
    Present(&'a DesktopGeneration),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DesktopCounters {
    pub residents: usize,
    pub starts: usize,
    pub viewers: usize,
    pub refused: [u32; 5],
}

/// Keep a committed generation unless this exact lifecycle proof says it ended.
/// A different live generation is not adopted and does not replace the charge.
pub(crate) fn retain(stored: Option<&DesktopGeneration>, evidence: ChargeEvidence<'_>)
    -> Option<DesktopGeneration>
{
    match evidence {
        ChargeEvidence::Unknown => stored.cloned(),
        ChargeEvidence::Gone(ended) => match stored {
            Some(current) if current == ended => None,
            kept => kept.cloned(),
        },
        ChargeEvidence::Present(_) => stored.cloned(),
    }
}

pub(crate) struct Capacity {
    pub(crate) confirmations: Mutex<crate::runtime_desktop::policy::Confirmations>,
    limits: Limits,
    state: Mutex<State>,
    pending: Arc<Semaphore>,
    refusals: Mutex<[u32; 5]>,
}

impl Capacity {
    fn new(limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            pending: Arc::new(Semaphore::new(limits.pending)),
            confirmations: Mutex::default(),
            limits,
            state: Mutex::default(),
            refusals: Mutex::new([0; 5]),
        })
    }

    pub(crate) fn recover(store: &CozoGraphShuttle) -> Result<Arc<Self>> {
        let capacity = Self::new(Limits::configured()?);
        let mut state = capacity.state.lock().map_err(|_| anyhow::anyhow!("desktop accounting unavailable"))?;
        for (owner, policy) in store.read_desktop_recovery()? {
            // Restart has no guest lifecycle proof yet. Unknown evidence keeps
            // the committed generation; it is not permission to drop it.
            let Some(generation) = retain(policy.generation.as_ref(), ChargeEvidence::Unknown) else {
                continue;
            };
            let key = Key::for_owner(&owner)?;
            ensure!(!state.residents.contains_key(&key), "ambiguous resident desktop");
            state.replace(key, Some(&generation));
        }
        drop(state);
        Ok(capacity)
    }

    /// Release this generation once. A repeat or a different generation does nothing.
    pub(crate) fn release_once(&self, key: Key, expected: &DesktopGeneration) -> bool {
        let Ok(mut state) = self.state.lock() else { return false };
        if state.residents.get(&key) != Some(expected) { return false; }
        state.replace(key, None);
        true
    }

    pub(crate) fn counters(&self) -> DesktopCounters {
        let refused = self.refusals.lock().map(|counts| *counts).unwrap_or([0; 5]);
        let Ok(state) = self.state.lock() else {
            return DesktopCounters { residents: 0, starts: 0, viewers: 0, refused };
        };
        DesktopCounters {
            residents: state.residents.len(),
            starts: state.starts,
            viewers: state.views.len(),
            refused,
        }
    }

    pub(crate) fn note(&self, reason: DesktopRefusal) {
        let index = (reason as u8 as usize).saturating_sub(1);
        if let Ok(mut counts) = self.refusals.lock()
            && let Some(count) = counts.get_mut(index)
        {
            *count = count.saturating_add(1);
        }
        let counts = self.counters();
        tracing::debug!(
            residents = counts.residents,
            starts = counts.starts,
            viewers = counts.viewers,
            refused = ?counts.refused,
            "desktop capacity"
        );
    }

    pub(crate) fn viewer_attached(&self, key: Key) -> bool {
        self.state.lock().ok().is_some_and(|state| {
            state.views.get(&key).is_some_and(|view| view.attached && !*view.revoke.borrow())
        })
    }

    pub(crate) fn holds(&self, key: Key, generation: &DesktopGeneration) -> bool {
        self.state.lock().ok().is_some_and(|state| state.residents.get(&key) == Some(generation))
    }

    pub(crate) fn pending(&self) -> Result<OwnedSemaphorePermit, DesktopRefusal> {
        self.pending.clone().try_acquire_owned().map_err(|_| {
            self.note(DesktopRefusal::Busy);
            DesktopRefusal::Busy
        })
    }

    pub(crate) fn claim(self: &Arc<Self>, key: Key, id: Uuid) -> Result<Claim, DesktopRefusal> {
        let mut state = self.state.lock().map_err(|_| DesktopRefusal::Unavailable)?;
        if state.closed || state.updating.contains(&key) {
            drop(state);
            self.note(DesktopRefusal::Unavailable);
            return Err(DesktopRefusal::Unavailable);
        }
        if state.views.contains_key(&key) {
            drop(state);
            self.note(DesktopRefusal::AlreadyInUse);
            return Err(DesktopRefusal::AlreadyInUse);
        }
        if state.views.len() >= self.limits.viewers.min(self.limits.encoders)
            || self.limits.viewer_bytes < INITIAL_BYTES
            || self.limits.bytes.saturating_sub(state.bytes) < INITIAL_BYTES
        {
            drop(state);
            self.note(DesktopRefusal::Busy);
            return Err(DesktopRefusal::Busy);
        }
        let (revoke, revoked) = watch::channel(false);
        let publication = Arc::new(AsyncMutex::new(()));
        state.views.insert(key, View {
            id, publication: publication.clone(), bytes: INITIAL_BYTES, attached: false, revoke,
        });
        state.bytes += INITIAL_BYTES;
        Ok(Claim { capacity: self.clone(), key, id, revoked, publication })
    }

    // Open and set_mode already share the execution root. Only a retained
    // claim can publish outside it. Serialize with that claim's observations
    // through the terminal commit, never holding the accounting mutex on I/O.
    pub(crate) async fn publication(&self, key: Key) -> Result<Option<OwnedMutexGuard<()>>> {
        let lock = self.state.lock().map_err(|_| anyhow::anyhow!("desktop accounting unavailable"))?
            .views.get(&key).map(|view| view.publication.clone());
        match lock {
            Some(lock) => Ok(Some(lock.lock_owned().await)),
            None => Ok(None),
        }
    }

    pub(crate) fn mode_view(&self, key: Key, expected: Option<&DesktopGeneration>) -> Result<Option<bool>> {
        let state = self.state.lock().map_err(|_| anyhow::anyhow!("desktop accounting unavailable"))?;
        ensure!(!state.closed && !state.updating.contains(&key) && state.residents.get(&key) == expected,
            "desktop generation changed");
        Ok(state.views.get(&key).map(|view| view.attached && !*view.revoke.borrow()))
    }

    pub(crate) fn begin_mode(&self, key: Key, expected: Option<&DesktopGeneration>) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| anyhow::anyhow!("desktop accounting unavailable"))?;
        ensure!(!state.closed && state.residents.get(&key) == expected && state.updating.insert(key),
            "desktop decision changed");
        // Close before CAS, not after its acknowledgement. An uncertain
        // write may have taken effect and cannot permit even one more frame.
        if let Some(view) = state.views.get(&key) {
            view.revoke.send_replace(true);
        }
        Ok(())
    }

    /// Keep the exact charge. Leave the fence up on an uncertain write.
    pub(crate) fn finish_mode(&self, key: Key, expected: Option<&DesktopGeneration>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.residents.get(&key) == expected {
            state.updating.remove(&key);
        }
    }

    pub(crate) fn revoke(&self, key: Key) {
        if let Ok(state) = self.state.lock()
            && let Some(view) = state.views.get(&key)
        {
            view.revoke.send_replace(true);
        }
    }

    /// `Ok(false)` means nothing is charged. A different resident is a conflict.
    pub(crate) fn begin_release(&self, key: Key, expected: Option<&DesktopGeneration>) -> Result<bool> {
        let mut state = self.state.lock().map_err(|_| anyhow::anyhow!("desktop accounting unavailable"))?;
        if state.updating.contains(&key) {
            return Err(anyhow::anyhow!("desktop generation changed"));
        }
        if state.residents.get(&key).is_none() { return Ok(false); }
        state.begin(&self.limits, key, expected, None).map_err(|_| anyhow::anyhow!("desktop generation changed"))?;
        Ok(true)
    }

    pub(crate) fn finish_release(&self, key: Key, cleared: bool) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if cleared {
            state.finish(key, None);
            if let Some(view) = state.views.get(&key) {
                view.revoke.send_replace(true);
            }
        } else {
            state.updating.remove(&key);
        }
    }

    fn release(&self, key: Key, id: Uuid) {
        if let Ok(mut state) = self.state.lock()
            && state.views.get(&key).is_some_and(|view| view.id == id)
            && let Some(view) = state.views.remove(&key)
        {
            state.bytes -= view.bytes;
        }
    }

    pub(crate) fn shutdown(&self) {
        self.pending.close();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        for view in state.views.values() {
            view.revoke.send_replace(true);
        }
    }

    /// The durable owner compares both the policy and the exact job/session.
    /// The blocking owner finishes accounting even if its async waiter was
    /// cancelled during a rename, authority change, or preparation timeout.
    pub(crate) async fn observe_generation(
        self: &Arc<Self>,
        publication: OwnedMutexGuard<()>,
        store: Arc<CozoGraphShuttle>,
        owner: &DesktopBinding,
        revision: u64,
        expected: Option<DesktopGeneration>,
        next: Option<DesktopGeneration>,
        revoke_if_empty: bool,
    ) -> Result<DesktopPolicy, DesktopRefusal> {
        let capacity = self.clone();
        let owner = owner.clone();
        let key = Key::for_owner(&owner).map_err(|_| DesktopRefusal::Denied)?;
        tokio::task::spawn_blocking(move || {
            let _publication = publication;
            capacity.state.lock().map_err(|_| DesktopRefusal::Unavailable)?
                .begin(&capacity.limits, key, expected.as_ref(), next.as_ref())?;
            let result = store.reconcile_desktop_generation(&owner, revision, expected.as_ref(), next);
            // A lost CAS acknowledgement is not proof of no effect. If even
            // authoritative readback fails, leave the charge fenced.
            let actual = match &result {
                Ok(policy) => Some(policy.generation.clone()),
                Err(_) => store.read_desktop_policy(&owner).ok().flatten().map(|p| p.generation),
            };
            if let Some(actual) = actual {
                let mut state = capacity.state.lock().map_err(|_| DesktopRefusal::Unavailable)?;
                state.finish(key, actual.as_ref());
                if actual.is_none() && revoke_if_empty
                    && let Some(view) = state.views.get(&key)
                {
                    view.revoke.send_replace(true);
                }
            }
            result.map_err(|_| DesktopRefusal::Unavailable)
        }).await.map_err(|_| DesktopRefusal::Unavailable)?
    }
}

pub(crate) struct Claim {
    capacity: Arc<Capacity>,
    key: Key,
    id: Uuid,
    revoked: watch::Receiver<bool>,
    publication: Arc<AsyncMutex<()>>,
}

impl Claim {
    pub(crate) async fn publication(&self) -> OwnedMutexGuard<()> {
        self.publication.clone().lock_owned().await
    }

    /// Serialize the positive guard edge with shutdown, generation replacement
    /// and compare-release. `decision` must never block on I/O or reenter us.
    pub(crate) fn decide<T>(
        &self,
        expected: Option<&DesktopGeneration>,
        decision: impl FnOnce() -> T,
    ) -> Option<T> {
        let state = self.capacity.state.lock().ok()?;
        let view = state.views.get(&self.key)?;
        if state.closed || view.id != self.id || *view.revoke.borrow()
            || state.updating.contains(&self.key) || state.residents.get(&self.key) != expected
        {
            return None;
        }
        Some(decision())
    }

    pub(crate) fn mark_attached(&self, attached: bool) -> bool {
        let Ok(mut state) = self.capacity.state.lock() else { return false };
        if attached && (state.closed || state.updating.contains(&self.key)) { return false; }
        let Some(view) = state.views.get_mut(&self.key) else { return false };
        if view.id != self.id || view.attached == attached || (attached && *view.revoke.borrow()) {
            return false;
        }
        view.attached = attached;
        true
    }

    pub(crate) fn current(&self) -> bool {
        self.capacity.state.lock().is_ok_and(|state| {
            !state.closed && state.views.get(&self.key)
                .is_some_and(|view| view.id == self.id && !*view.revoke.borrow())
        })
    }

    pub(crate) fn revocation(&self) -> watch::Receiver<bool> {
        self.revoked.clone()
    }

    pub(crate) fn reserve_bytes(&self, bytes: u64) -> bool {
        if bytes == 0 || bytes > self.capacity.limits.viewer_bytes {
            return false;
        }
        let Ok(mut state) = self.capacity.state.lock() else { return false };
        if state.closed || state.updating.contains(&self.key) { return false; }
        let free = self.capacity.limits.bytes.saturating_sub(state.bytes);
        let Some(view) = state.views.get_mut(&self.key) else { return false };
        let increase = bytes.saturating_sub(view.bytes);
        if view.id != self.id || *view.revoke.borrow() || increase > free {
            return false;
        }
        view.bytes += increase;
        state.bytes += increase;
        true
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.capacity.release(self.key, self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supplied_ceiling_restricts_admission_even_when_other_settings_are_absent() {
        let limits = Limits::read(|name| Ok((name == "OP_DESKTOP_VIEWERS").then(|| "1".into()))).unwrap();
        let capacity = Capacity::new(limits);
        let _first = capacity.claim(key(), Uuid::new_v4()).unwrap();
        assert!(matches!(capacity.claim(key(), Uuid::new_v4()), Err(DesktopRefusal::Busy)));
    }

    #[test]
    fn unreadable_empty_zero_and_overflowing_limits_never_restore_defaults() {
        let denied = std::io::ErrorKind::PermissionDenied;
        assert!(Limits::read(|_| Err(std::io::Error::from(denied).into())).is_err());
        for value in ["", "0", "-1", "4MB", "18446744073709551616"] {
            assert!(Limits::read(|name| {
                Ok((name == "OP_DESKTOP_VIEWER_BYTES").then(|| value.to_owned()))
            }).is_err());
        }
        assert!(Limits::read(|name| {
            Ok((name == "OP_DESKTOP_PENDING").then(|| (Semaphore::MAX_PERMITS + 1).to_string()))
        }).is_err());
    }

    fn key() -> Key { Key(Uuid::new_v4(), Uuid::new_v4()) }
    fn bounds() -> Limits {
        Limits { pending: 1, viewers: 2, encoders: 2, residents: 2, starts: 1,
            bytes: 2 * INITIAL_BYTES, viewer_bytes: 2 * INITIAL_BYTES }
    }

    #[test]
    fn late_release_cannot_cancel_a_successor_or_free_its_bytes() {
        let capacity = Capacity::new(bounds());
        let key = key();
        let original = capacity.claim(key, Uuid::new_v4()).unwrap();
        assert!(matches!(capacity.claim(key, Uuid::new_v4()), Err(DesktopRefusal::AlreadyInUse)));
        capacity.release(key, original.id);
        let current = capacity.claim(key, Uuid::new_v4()).unwrap();
        drop(original);
        assert!(current.current());
        assert!(matches!(capacity.claim(key, Uuid::new_v4()), Err(DesktopRefusal::AlreadyInUse)));
        assert_eq!(capacity.state.lock().unwrap().bytes, INITIAL_BYTES);
    }

    #[test]
    fn committing_off_fences_frames_jobs_and_queued_claims_before_releasing_the_viewer() {
        let capacity = Capacity::new(bounds());
        let target = key();
        let viewer = capacity.claim(target, Uuid::new_v4()).unwrap();
        let job = DesktopGeneration::Starting(Uuid::new_v4().to_string());
        capacity.state.lock().unwrap().replace(target, Some(&job));
        capacity.begin_mode(target, Some(&job)).unwrap();
        assert_eq!(viewer.decide(Some(&job), || "frame"), None);
        assert!(!viewer.reserve_bytes(INITIAL_BYTES + 1));
        assert!(!viewer.mark_attached(true));
        let running = DesktopGeneration::Running(Uuid::new_v4().to_string());
        assert!(capacity.state.lock().unwrap().begin(&capacity.limits, target,
            Some(&job), Some(&running)).is_err());
        let revoked = viewer.revocation();
        capacity.finish_mode(target, Some(&job));
        assert!(*revoked.borrow());
        assert_eq!(viewer.decide(Some(&job), || "stale frame"), None);
        drop(viewer);
        assert_eq!(capacity.state.lock().unwrap().starts, 1);
        // Unknown persistence across a second change must not let a queued
        // open through even after the last viewer has gone away.
        capacity.begin_mode(target, Some(&job)).unwrap();
        assert!(capacity.claim(target, Uuid::new_v4()).is_err());
    }

    #[tokio::test]
    async fn off_cannot_be_overtaken_by_an_old_publication_after_release() {
        let capacity = Capacity::new(bounds());
        let target = key();
        let viewer = capacity.claim(target, Uuid::new_v4()).unwrap();
        let held = viewer.publication().await;
        let change = capacity.publication(target);
        tokio::pin!(change);
        assert!(futures::poll!(&mut change).is_pending());
        drop(held);
        let mode = change.await.unwrap().unwrap();
        let late = viewer.publication();
        tokio::pin!(late);
        assert!(futures::poll!(&mut late).is_pending());
        capacity.begin_mode(target, None).unwrap();
        capacity.finish_mode(target, None);
        drop(mode);
        let _release = late.await;
        assert!(!viewer.current());
        assert!(!viewer.mark_attached(true));
    }

    #[test]
    fn generation_transition_fences_frame_release_and_shutdown_beats_stale_claim() {
        let capacity = Capacity::new(bounds());
        let target = key();
        let viewer = capacity.claim(target, Uuid::new_v4()).unwrap();
        let job = DesktopGeneration::Starting(Uuid::new_v4().to_string());
        let running = DesktopGeneration::Running(Uuid::new_v4().to_string());
        capacity.state.lock().unwrap().begin(&capacity.limits, target, None, Some(&job)).unwrap();
        assert_eq!(viewer.decide(None, || panic!("stale viewer released output")), None::<()>);
        assert_eq!(viewer.decide(Some(&job), || panic!("job CAS not confirmed")), None::<()>);
        capacity.state.lock().unwrap().finish(target, Some(&running));
        assert_eq!(viewer.decide(Some(&job), || panic!("old job approved")), None::<()>);
        assert_eq!(viewer.decide(Some(&running), || "frame"), Some("frame"));
        assert!(!viewer.mark_attached(false));
        assert!(viewer.mark_attached(true));
        capacity.shutdown();
        assert!(viewer.mark_attached(false));
        assert!(!viewer.mark_attached(false));
        assert_eq!(viewer.decide(Some(&running), || panic!("shutdown bypassed")), None::<()>);
    }

    #[test]
    fn incomplete_bundle_never_acquires_a_viewer() {
        for limits in [Limits { viewers: 1, ..bounds() }, Limits { encoders: 1, ..bounds() },
            Limits { bytes: INITIAL_BYTES, ..bounds() }]
        {
            let capacity = Capacity::new(limits);
            let first = capacity.claim(key(), Uuid::new_v4()).unwrap();
            let other = key();
            assert!(matches!(capacity.claim(other, Uuid::new_v4()), Err(DesktopRefusal::Busy)));
            drop(first);
            let next = capacity.claim(other, Uuid::new_v4()).unwrap();
            assert!(!next.reserve_bytes(u64::MAX));
            assert_eq!(capacity.state.lock().unwrap().bytes, INITIAL_BYTES);
        }
    }

    #[test]
    fn final_slot_has_one_winner_and_rejected_growth_is_not_charged() {
        let capacity = Capacity::new(Limits { viewers: 1, ..bounds() });
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let race = || { barrier.wait(); capacity.claim(key(), Uuid::new_v4()) };
            let other = scope.spawn(race);
            [race(), other.join().unwrap()]
        });
        let winner = results.iter().find_map(|r| r.as_ref().ok()).unwrap();
        assert_eq!(results.iter().filter(|r| matches!(r, Err(DesktopRefusal::Busy))).count(), 1);
        assert!(winner.reserve_bytes(INITIAL_BYTES * 2));
        assert!(!winner.reserve_bytes(INITIAL_BYTES * 2 + 1));
        assert_eq!(capacity.state.lock().unwrap().bytes, INITIAL_BYTES * 2);
        capacity.shutdown();
        assert!(!winner.current());
        assert!(!winner.reserve_bytes(1));
    }

    #[test]
    fn a_disconnected_workspace_and_uncertain_job_remain_charged() {
        let capacity = Capacity::new(bounds());
        let (first, second) = (key(), key());
        let job = DesktopGeneration::Starting(Uuid::new_v4().to_string());
        let running = DesktopGeneration::Running(Uuid::new_v4().to_string());
        let mut state = capacity.state.lock().unwrap();
        state.begin(&capacity.limits, first, None, Some(&job)).unwrap();
        state.finish(first, Some(&job));
        assert!(matches!(state.begin(&capacity.limits, second, None, Some(&job)), Err(DesktopRefusal::Busy)));
        state.begin(&capacity.limits, first, Some(&job), Some(&running)).unwrap();
        state.finish(first, Some(&running));
        assert!(state.begin(&capacity.limits, first, Some(&job), None).is_err());
        state.begin(&capacity.limits, second, None, Some(&job)).unwrap();
        state.finish(second, Some(&job));
        assert!(matches!(state.begin(&capacity.limits, key(), None, Some(&running)), Err(DesktopRefusal::Busy)));
        drop(state);
        let viewer = capacity.claim(first, Uuid::new_v4()).unwrap();
        drop(viewer);
        let mut state = capacity.state.lock().unwrap();
        assert_eq!(state.residents.len(), 2);
        assert_eq!(state.starts, 1);
        state.begin(&capacity.limits, first, Some(&running), None).unwrap();
        state.finish(first, None);
        assert!(state.begin(&capacity.limits, first, Some(&running), None).is_err());
        assert_eq!(state.starts, 1);
    }

    #[test]
    fn missing_evidence_keeps_a_charge_and_a_repeat_release_does_not_free_another() {
        let job = DesktopGeneration::Starting(Uuid::new_v4().to_string());
        let other = DesktopGeneration::Running(Uuid::new_v4().to_string());
        assert_eq!(retain(Some(&job), ChargeEvidence::Unknown).as_ref(), Some(&job));
        assert_eq!(retain(Some(&job), ChargeEvidence::Present(&other)).as_ref(), Some(&job));
        assert_eq!(retain(None, ChargeEvidence::Present(&job)), None);
        assert_eq!(retain(Some(&job), ChargeEvidence::Gone(&other)).as_ref(), Some(&job));
        assert_eq!(retain(Some(&job), ChargeEvidence::Gone(&job)), None);
        let capacity = Capacity::new(Limits { residents: 1, starts: 1, ..bounds() });
        let first = key();
        {
            let mut state = capacity.state.lock().unwrap();
            state.begin(&capacity.limits, first, None, Some(&job)).unwrap();
            state.finish(first, Some(&job));
            assert!(state.begin(&capacity.limits, key(), None, Some(&other)).is_err());
        }
        assert!(!capacity.release_once(first, &other));
        assert!(capacity.release_once(first, &job));
        assert!(!capacity.release_once(first, &job));
        assert_eq!(capacity.counters(), DesktopCounters { residents: 0, starts: 0, viewers: 0, refused: [0; 5] });
        let viewer = capacity.claim(key(), Uuid::new_v4()).unwrap();
        drop(viewer);
        assert_eq!(capacity.counters().viewers, 0);
    }

    #[test]
    fn pending_permit_cannot_be_held_by_a_rejected_request() {
        let capacity = Capacity::new(bounds());
        let pending = capacity.pending().unwrap();
        assert!(matches!(capacity.pending(), Err(DesktopRefusal::Busy)));
        drop(pending);
        assert!(capacity.pending().is_ok());
    }
}
