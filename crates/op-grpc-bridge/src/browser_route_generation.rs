//! Process-local lifetime for an already-admitted browser route.
//!
//! This registry does not discover or authenticate an identity. Its trusted
//! caller supplies the committed lifetime session and an opaque fingerprint of
//! the exact live container binding. A lease is inherited by the admitted
//! carrier; it is never reconstructed from browser request data.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

const MAX_ACTIVE_SESSIONS: usize = 128;

/// Opaque digest of the exact native container binding admitted by the caller.
///
/// The registry deliberately assigns no meaning to its bytes. In particular,
/// it contains no browser-provided selector.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExactBindingFingerprint([u8; 32]);

impl ExactBindingFingerprint {
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for ExactBindingFingerprint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ExactBindingFingerprint([redacted])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum RouteGenerationError {
    #[error("route session is not a canonical lifetime session id")]
    InvalidSession,
    #[error("route expiration is invalid")]
    InvalidExpiration,
    #[error("route registry capacity is exhausted")]
    Capacity,
    #[error("route generation space is exhausted")]
    GenerationExhausted,
    #[error("route registry is unavailable")]
    Poisoned,
    #[error("lease belongs to another route registry")]
    ForeignLease,
    #[error("route is inactive")]
    Inactive,
    #[error("route was replaced by a newer login generation")]
    Replaced,
    #[error("route expired")]
    Expired,
    #[error("route container binding changed")]
    BindingMismatch,
}

struct RegistryIdentity;

struct Route {
    generation: u64,
    fingerprint: ExactBindingFingerprint,
    expires_at: i64,
    revoked: watch::Sender<bool>,
    /// The identity's grants, resolved by the login that owns this route.
    grants: Option<Arc<crate::admission::LoginGrants>>,
}

impl Route {
    fn revoke(self) {
        // `send_replace` records revocation even when no receiver is currently
        // waiting. Existing and subsequently polled lease receivers see it.
        let _ = self.revoked.send_replace(true);
    }
}

struct RegistryState {
    last_generation: u64,
    routes: HashMap<String, Route>,
}

impl RegistryState {
    fn revoke_all(&mut self) {
        for (_, route) in self.routes.drain() {
            route.revoke();
        }
    }
}

/// One admitted generation. Clones name the same generation and subscribe to
/// the same revocation signal; they do not create another route.
#[derive(Clone)]
pub(crate) struct Lease {
    registry: Weak<RegistryIdentity>,
    session_id: Arc<str>,
    generation: u64,
    expires_at: i64,
    revoked: watch::Receiver<bool>,
}

impl Lease {
    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// Point-in-time convenience check. Exact container binding still requires
    /// [`Registry::validate`]. A closed registry is inactive.
    pub(crate) fn is_active(&self) -> bool {
        unix_now().is_some_and(|now| self.is_active_at(now))
    }

    pub(crate) fn is_active_at(&self, now: i64) -> bool {
        self.registry.upgrade().is_some()
            && self.revoked.has_changed().is_ok()
            && !*self.revoked.borrow()
            && self.expires_at > now
    }

    /// `false` means live and `true` means revoked. Channel closure must also be
    /// treated as revocation, so registry teardown fails closed.
    pub(crate) fn revocation_receiver(&self) -> watch::Receiver<bool> {
        self.revoked.clone()
    }
}

/// Bounded, process-local generations keyed only by committed lifetime session.
pub(crate) struct Registry {
    identity: Arc<RegistryIdentity>,
    state: Mutex<RegistryState>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub(crate) fn new() -> Self {
        Self {
            identity: Arc::new(RegistryIdentity),
            state: Mutex::new(RegistryState {
                last_generation: 0,
                routes: HashMap::new(),
            }),
        }
    }

    /// Atomically revoke this session's previous login generation and install a
    /// new one. Capacity is counted by session, so replacing an existing entry
    /// remains possible at the bound.
    pub(crate) fn replace(
        &self,
        session_id: &str,
        fingerprint: ExactBindingFingerprint,
        expires_at: i64,
    ) -> Result<Lease, RouteGenerationError> {
        require_session(session_id)?;
        let now = unix_now().ok_or(RouteGenerationError::InvalidExpiration)?;
        if expires_at <= now {
            return Err(RouteGenerationError::InvalidExpiration);
        }

        let mut state = self.lock_state()?;
        let expired = state
            .routes
            .iter()
            .filter(|(_, route)| route.expires_at <= now)
            .map(|(session, _)| session.clone())
            .collect::<Vec<_>>();
        for session in expired {
            if let Some(route) = state.routes.remove(&session) {
                route.revoke();
            }
        }
        let replacing = state.routes.contains_key(session_id);
        if !replacing {
            if state.routes.len() >= MAX_ACTIVE_SESSIONS {
                return Err(RouteGenerationError::Capacity);
            }
            state
                .routes
                .try_reserve(1)
                .map_err(|_| RouteGenerationError::Capacity)?;
        }
        let generation = state
            .last_generation
            .checked_add(1)
            .ok_or(RouteGenerationError::GenerationExhausted)?;
        let (revoked, receiver) = watch::channel(false);
        let session_id: Arc<str> = Arc::from(session_id);

        // The lock is the linearization point. Revoke before insertion so no
        // observer can validate old and new generations concurrently.
        if let Some(previous) = state.routes.remove(session_id.as_ref()) {
            previous.revoke();
        }
        state.routes.insert(
            session_id.to_string(),
            Route {
                generation,
                fingerprint,
                expires_at,
                revoked,
                grants: None,
            },
        );
        state.last_generation = generation;

        Ok(Lease {
            registry: Arc::downgrade(&self.identity),
            session_id,
            generation,
            expires_at,
            revoked: receiver,
        })
    }

    /// Keep the login's grants for exactly as long as its route. A session
    /// without a route keeps none.
    pub(crate) fn pin_grants(
        &self,
        session_id: &str,
        grants: Arc<crate::admission::LoginGrants>,
    ) -> Result<(), RouteGenerationError> {
        if let Some(route) = self.lock_state()?.routes.get_mut(session_id) {
            route.grants = Some(grants);
        }
        Ok(())
    }

    pub(crate) fn grants(
        &self,
        session_id: &str,
    ) -> Result<Option<Arc<crate::admission::LoginGrants>>, RouteGenerationError> {
        Ok(self.lock_state()?.routes.get(session_id).and_then(|route| route.grants.clone()))
    }

    /// Revalidate the exact generation and live binding at one caller-supplied
    /// Unix time. Expiry or a binding change revokes the generation so active
    /// carrier descriptors receive the same fail-closed signal.
    pub(crate) fn validate(
        &self,
        lease: &Lease,
        current_fingerprint: &ExactBindingFingerprint,
        now: i64,
    ) -> Result<(), RouteGenerationError> {
        let owner = lease
            .registry
            .upgrade()
            .ok_or(RouteGenerationError::Inactive)?;
        if !Arc::ptr_eq(&owner, &self.identity) {
            return Err(RouteGenerationError::ForeignLease);
        }

        let mut state = self.lock_state()?;
        let route = match state.routes.get(lease.session_id()) {
            Some(route) if route.generation != lease.generation => {
                return Err(RouteGenerationError::Replaced);
            }
            Some(route) => route,
            None => return Err(RouteGenerationError::Inactive),
        };
        if *lease.revoked.borrow() || lease.revoked.has_changed().is_err() {
            return Err(RouteGenerationError::Inactive);
        }

        let invalid = if route.expires_at != lease.expires_at {
            Some(RouteGenerationError::Replaced)
        } else if route.expires_at <= now {
            Some(RouteGenerationError::Expired)
        } else if route.fingerprint != *current_fingerprint {
            Some(RouteGenerationError::BindingMismatch)
        } else {
            None
        };
        if let Some(error) = invalid {
            if let Some(route) = state.routes.remove(lease.session_id()) {
                route.revoke();
            }
            return Err(error);
        }
        Ok(())
    }

    /// Compare-and-revoke. A missing session or a newer generation returns
    /// `false` and is never allowed to revoke that newer route.
    pub(crate) fn revoke(
        &self,
        session_id: &str,
        generation: u64,
    ) -> Result<bool, RouteGenerationError> {
        require_session(session_id)?;
        let mut state = self.lock_state()?;
        if !state
            .routes
            .get(session_id)
            .is_some_and(|route| route.generation == generation)
        {
            return Ok(false);
        }
        let route = state
            .routes
            .remove(session_id)
            .ok_or(RouteGenerationError::Inactive)?;
        route.revoke();
        Ok(true)
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, RegistryState>, RouteGenerationError> {
        match self.state.lock() {
            Ok(state) => Ok(state),
            Err(poisoned) => {
                // Never recover authority from poisoned state. Best-effort
                // notification closes every lease that existed before failure.
                let mut state = poisoned.into_inner();
                state.revoke_all();
                Err(RouteGenerationError::Poisoned)
            }
        }
    }
}

fn require_session(session_id: &str) -> Result<(), RouteGenerationError> {
    if uuid::Uuid::parse_str(session_id)
        .is_ok_and(|session| session.to_string() == session_id)
    {
        Ok(())
    } else {
        Err(RouteGenerationError::InvalidSession)
    }
}

fn unix_now() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
}
