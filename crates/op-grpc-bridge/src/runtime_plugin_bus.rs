//! The bridge's seat on the shared plugins bus.
//!
//! The bridge connects to the plugins bus (a dbus-daemon that also carries
//! polkit and other cross-container services), owns `org.opdbus.v1.plugins`
//! and serves two kinds of object on that one connection:
//!
//! - `org.opdbus.v1.CallerV1` at `/org/opdbus/v1/caller`: a caller binds its
//!   bus connection to one identity here first (`BindCurrentContainer`, or
//!   host root's `Bind(session)`), then uses the same connection for
//!   publication, duplex streams and native-generation admission.
//! - `org.opdbus.v1.PluginV1` at `/org/opdbus/v1/plugins/{id}`: the sealed
//!   methods. A hosted login uses the bridge's own unique sender and the
//!   one-shot binding already consumed by its mounted descriptor.
//!
//! The bus lets container root in without a uid: it authenticates ANONYMOUS,
//! because a container's root is a remapped uid on the host. Authority never
//! comes from SASL. For each sender the bridge asks the daemon for the
//! connecting process (`GetConnectionCredentials`: ProcessFD and ProcessID),
//! pins that process by pidfd, start time and namespaces, and binds it to the
//! committed native Incus container or the host identity. State is per unique
//! bus name and is dropped the moment the daemon reports that name gone.

use std::collections::{HashMap, HashSet};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use futures::StreamExt;
use op_state_store::method_receipt::{
    MAX_METHOD_ARGUMENT_BYTES, MAX_METHOD_RECEIPT_BYTES, MethodExecutionReceipt,
};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;
use zbus::message::Header;

use crate::runtime::{Runtime, RuntimeError, RuntimeResult, VerifiedCaller};
use op_plugins::state_plugins::tls::{LOGIN, PLUGIN_NAME as TLS};

#[path = "runtime_caller_identity.rs"]
mod identity;
use identity::{CallerIdentity, ProcessIdentity};

/// The plugins bus the bridge joins. `OPDBUS_PLUGIN_BUS_ADDRESS` overrides it.
pub(crate) const DEFAULT_PLUGIN_BUS_ADDRESS: &str = "unix:path=/run/opdbus/bus/plugins.sock";
pub(crate) const PLUGIN_BUS_NAME: &str = "org.opdbus.v1.plugins";
const CALLER_OBJECT_PATH: &str = "/org/opdbus/v1/caller";
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound senders at once; a bind beyond this is refused, never queued.
const MAX_BOUND_SENDERS: usize = 256;
const MAX_IN_FLIGHT_CALLS: usize = 64;

/// One bound sender: its pinned identity and its per-connection channels.
struct SenderState {
    identity: Arc<CallerIdentity>,
    named_host: bool,
    publication: tokio::sync::Mutex<Option<crate::runtime_publication::Publication>>,
    waiting: tokio::sync::Mutex<()>,
    duplex: tokio::sync::Mutex<Option<Arc<crate::runtime_fuse::CallerDuplex>>>,
    /// The calls this sender has running, by plugin and operation id. Only
    /// these answer its `ReadProgress`.
    running: Mutex<HashMap<(String, uuid::Uuid), String>>,
    /// Marked when the daemon reports the sender's unique name gone.
    lifetime: tokio::sync::watch::Sender<bool>,
}

/// Removes one running call from its sender when the call ends.
struct RunningCall<'a>(&'a SenderState, (String, uuid::Uuid));

impl Drop for RunningCall<'_> {
    fn drop(&mut self) {
        if let Ok(mut running) = self.0.running.lock() {
            running.remove(&self.1);
        }
    }
}

impl SenderState {
    async fn gateway_caller(&self) -> zbus::fdo::Result<crate::runtime::VerifiedCaller> {
        if !self.named_host {
            return Err(zbus::fdo::Error::AccessDenied(
                "provider gateway requires a named host binding".into(),
            ));
        }
        self.identity.caller().await.map_err(binding_denial)
    }

    async fn disconnected(&self) {
        // A request can acquire its state before NameOwnerChanged, then
        // subscribe after removal. Wait for the value, not just a new edge.
        let mut receiver = self.lifetime.subscribe();
        let _ = receiver.wait_for(|gone| *gone).await;
    }
}

/// Every bound sender, keyed by its unique bus name.
#[derive(Default)]
struct Senders {
    bound: HashMap<String, Arc<SenderState>>,
    binding: HashSet<String>,
}

/// A single-use name for one sender's live browser connection, so that the
/// same identity's publication sender can bind confirmation delivery to it.
struct ConfirmationRendezvous {
    carrier: std::sync::Weak<crate::ui_decision::DecisionCarrier>,
    identity: (String, String, String),
    expires: std::time::Instant,
}

const RENDEZVOUS_LIFETIME: Duration = Duration::from_secs(10);
const MAX_RENDEZVOUS: usize = 256;

#[derive(Clone)]
struct Registry {
    senders: Arc<Mutex<Senders>>,
    rendezvous: Arc<Mutex<HashMap<uuid::Uuid, ConfirmationRendezvous>>>,
    host: Arc<ProcessIdentity>,
    catalog_dir: PathBuf,
    state_dir: String,
    identity_store: Arc<op_cozo_store::CozoGraphShuttle>,
}

fn sender_name(header: &Header<'_>) -> zbus::fdo::Result<String> {
    header
        .sender()
        .map(|sender| sender.to_string())
        .ok_or_else(|| zbus::fdo::Error::AccessDenied("message has no sender".into()))
}

impl Registry {
    fn state(&self, header: &Header<'_>) -> zbus::fdo::Result<Arc<SenderState>> {
        let sender = sender_name(header)?;
        self.senders
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed("sender registry poisoned".into()))?
            .bound
            .get(&sender)
            .cloned()
            .ok_or_else(|| zbus::fdo::Error::AccessDenied("caller is not bound".into()))
    }

    /// Capture the sender's process from the bus daemon and bind it. Exactly
    /// one bind per unique name; concurrent binds from one name are refused.
    async fn bind(
        &self,
        connection: &zbus::Connection,
        header: &Header<'_>,
        session: Option<&str>,
    ) -> zbus::fdo::Result<bool> {
        let sender = sender_name(header)?;
        {
            let mut senders = self
                .senders
                .lock()
                .map_err(|_| zbus::fdo::Error::Failed("sender registry poisoned".into()))?;
            if senders.bound.contains_key(&sender) || !senders.binding.insert(sender.clone()) {
                return Err(zbus::fdo::Error::AccessDenied("caller is already bound".into()));
            }
            if senders.bound.len() + senders.binding.len() > MAX_BOUND_SENDERS {
                senders.binding.remove(&sender);
                return Err(zbus::fdo::Error::LimitsExceeded("plugins bus is at its caller limit".into()));
            }
        }
        let outcome = self.capture_and_bind(connection, &sender, session).await;
        {
            let mut senders = self
                .senders
                .lock()
                .map_err(|_| zbus::fdo::Error::Failed("sender registry poisoned".into()))?;
            senders.binding.remove(&sender);
            let identity = outcome.map_err(binding_denial)?;
            let (lifetime, _) = tokio::sync::watch::channel(false);
            senders.bound.insert(
                sender.clone(),
                Arc::new(SenderState {
                    identity,
                    named_host: session.is_some(),
                    publication: Default::default(),
                    waiting: Default::default(),
                    duplex: Default::default(),
                    running: Default::default(),
                    lifetime,
                }),
            );
        }
        // The name may have left between capture and insert; the
        // NameOwnerChanged watcher would then have nothing to remove.
        let still_here = async {
            let dbus = zbus::fdo::DBusProxy::new(connection).await?;
            let name = zbus::names::BusName::try_from(sender.as_str())?;
            Ok::<_, anyhow::Error>(dbus.name_has_owner(name).await?)
        }
        .await
        .unwrap_or(false);
        if !still_here {
            self.forget(&sender);
            return Err(zbus::fdo::Error::AccessDenied("caller left during binding".into()));
        }
        Ok(true)
    }

    async fn capture_and_bind(
        &self,
        connection: &zbus::Connection,
        sender: &str,
        session: Option<&str>,
    ) -> Result<Arc<CallerIdentity>> {
        let dbus = zbus::fdo::DBusProxy::new(connection).await?;
        let credentials = tokio::time::timeout(
            NEGOTIATION_TIMEOUT,
            dbus.get_connection_credentials(zbus::names::BusName::try_from(sender)?),
        )
        .await
        .context("bus credentials timed out")??;
        // Named binding is privileged. Require the bus daemon's EXTERNAL
        // root credential as well as the live pidfd and both host namespaces.
        if session.is_some() && credentials.unix_user_id() != Some(0) {
            anyhow::bail!("named binding requires authenticated host root");
        }
        let pid = credentials
            .process_id()
            .context("bus daemon gave no process id for the caller")?;
        let pidfd = credentials
            .process_fd()
            .context("bus daemon gave no process fd for the caller")?
            .as_fd()
            .try_clone_to_owned()?;
        let identity = CallerIdentity::capture_process(
            pidfd,
            pid,
            self.host.clone(),
            self.catalog_dir.clone(),
            self.state_dir.clone(),
            self.identity_store.clone(),
        )?;
        match session {
            Some(session) => identity.bind(session).await?,
            None => identity.bind_current_container().await?,
        }
        Ok(identity)
    }

    fn forget(&self, sender: &str) {
        let Ok(mut senders) = self.senders.lock() else {
            return;
        };
        let Some(state) = senders.bound.remove(sender) else {
            return;
        };
        drop(senders);
        state.lifetime.send_replace(true);
        tokio::spawn(async move {
            if let Some(endpoint) = state.duplex.lock().await.take() {
                endpoint.abort();
            }
        });
    }
}

struct CallerSession {
    registry: Registry,
    runtime: Arc<Runtime>,
}

#[zbus::interface(name = "org.opdbus.v1.CallerV1")]
impl CallerSession {
    async fn open_publication(&self, #[zbus(header)] header: Header<'_>, catalog: &str, generation: u64) -> i32 {
        let Ok(state) = self.registry.state(&header) else { return libc::EACCES };
        let Ok(mut slot) = state.publication.try_lock() else { return libc::EBUSY };
        if slot.is_some() { return libc::EALREADY; }
        let Ok(caller) = state.identity.caller().await else { return libc::EACCES };
        // Guest-local FUSE no longer enters through FuseExecutor's host
        // mount. Preserve the same workspace fence using the already pinned
        // native bus process, and terminate it when that unique sender leaves.
        // Named host bindings intentionally receive no guest workspace proof.
        let workspace = state.identity.native_workspace_uuid()
            .map(|uuid| (uuid.to_owned(), state.lifetime.subscribe()));
        let opened = match workspace {
            Some(workspace) => crate::runtime_publication::Publication::open_mounted(
                self.runtime.clone(), caller, catalog, generation, Some(workspace),
            ).await,
            None => crate::runtime_publication::Publication::open(
                self.runtime.clone(), caller, catalog, generation,
            ).await,
        };
        match opened {
            Ok(reader) => { *slot = Some(reader); 0 }
            Err(error) => error,
        }
    }

    async fn read_publication(&self, #[zbus(header)] header: Header<'_>, request: &str, schema_pin: &str) -> (i32, Vec<u8>) {
        use _3tched_fs::publication::Source;
        if request.len() > 256 || schema_pin.len() > 64 { return (libc::EINVAL, vec![]); }
        let Ok(state) = self.registry.state(&header) else { return (libc::EACCES, vec![]) };
        let Ok(req) = serde_json::from_str(request) else { return (libc::EINVAL, vec![]) };
        let Ok(mut slot) = state.publication.try_lock() else { return (libc::EBUSY, vec![]) };
        let Some(reader) = slot.as_mut() else { return (libc::EBADF, vec![]) };
        let schema_pin = (!schema_pin.is_empty()).then(|| schema_pin.to_owned());
        let subscription = match &req {
            _3tched_fs::publication::Request::Subscribe => Some("public"),
            _3tched_fs::publication::Request::SubscribeDesktop => Some("desktop"),
            _3tched_fs::publication::Request::SubscribeConfirmations(_) => Some("confirmations"),
            _ => None,
        };
        match reader.query(req, schema_pin).await {
            Ok(bytes) => {
                if let Some(kind) = subscription {
                    tracing::info!(kind, "CallerV1.ReadPublication subscribed");
                }
                (0, bytes)
            }
            Err(error) => {
                if let Some(kind) = subscription {
                    tracing::warn!(kind, errno = error, "CallerV1.ReadPublication subscription refused");
                }
                *slot = None;
                (error, vec![])
            }
        }
    }

    /// On the sender that owns a live browser connection: a short-lived,
    /// single-use name for it. It carries no authority by itself.
    async fn issue_confirmation_rendezvous(&self, #[zbus(header)] header: Header<'_>) -> (i32, String) {
        let Ok(state) = self.registry.state(&header) else { return (libc::EACCES, String::new()) };
        let Ok(caller) = state.identity.caller().await else { return (libc::EACCES, String::new()) };
        let Some(endpoint) = state.duplex.lock().await.clone() else { return (libc::EBADF, String::new()) };
        let Some(carrier) = endpoint.decision_carrier().await else { return (libc::EPIPE, String::new()) };
        let Ok(mut pending) = self.registry.rendezvous.lock() else { return (libc::EIO, String::new()) };
        let now = std::time::Instant::now();
        pending.retain(|_, entry| entry.expires > now && entry.carrier.strong_count() > 0);
        if pending.len() >= MAX_RENDEZVOUS { return (libc::EBUSY, String::new()); }
        let token = uuid::Uuid::new_v4();
        pending.insert(token, ConfirmationRendezvous {
            carrier: Arc::downgrade(&carrier),
            identity: (caller.principal_id, caller.session_id, caller.session_genesis),
            expires: now + RENDEZVOUS_LIFETIME,
        });
        (0, token.to_string())
    }

    /// On the publication sender of the same identity: consume the name and
    /// bind this descriptor's confirmation delivery to that connection.
    async fn bind_confirmations(&self, #[zbus(header)] header: Header<'_>, token: &str) -> i32 {
        let Ok(token) = uuid::Uuid::parse_str(token) else { return libc::EINVAL };
        let Ok(state) = self.registry.state(&header) else { return libc::EACCES };
        let Ok(caller) = state.identity.caller().await else { return libc::EACCES };
        let entry = match self.registry.rendezvous.lock() {
            Ok(mut pending) => pending.remove(&token),
            Err(_) => return libc::EIO,
        };
        let Some(entry) = entry.filter(|entry| entry.expires > std::time::Instant::now()) else { return libc::EACCES };
        if entry.identity != (caller.principal_id.clone(), caller.session_id.clone(), caller.session_genesis.clone()) {
            return libc::EACCES;
        }
        let Some(carrier) = entry.carrier.upgrade() else { return libc::EPIPE };
        let Ok(mut slot) = state.publication.try_lock() else { return libc::EBUSY };
        let Some(reader) = slot.as_mut() else { return libc::EBADF };
        match reader.bind_decision_carrier(carrier) {
            Ok(()) => 0,
            Err(errno) => errno,
        }
    }

    async fn wait_publication(&self, #[zbus(header)] header: Header<'_>) -> (i32, bool) {
        use _3tched_fs::publication::Source;
        let Ok(state) = self.registry.state(&header) else { return (libc::EACCES, false) };
        let Ok(_one) = state.waiting.try_lock() else { return (libc::EBUSY, false) };
        let ready = {
            let slot = state.publication.lock().await;
            match slot.as_ref().ok_or(libc::EBADF).and_then(Source::readiness) {
                Ok(ready) => ready,
                Err(errno) => return (errno, false),
            }
        };
        let result = tokio::select! {
            biased;
            _ = state.disconnected() => Err(libc::EPIPE),
            result = ready.wait() => result,
        };
        match result {
            Ok(pending) => (0, pending),
            Err(errno) => { state.publication.lock().await.take(); (errno, false) }
        }
    }

    /// Accept a stream declared by the exact sealed plugin schema. The sender
    /// has already been bound from its bus-reported process to one native
    /// container; none of these arguments can select another identity.
    async fn open_duplex(
        &self,
        #[zbus(header)] header: Header<'_>,
        plugin: &str,
        stream: &str,
        schema_hash: &str,
        control: &str,
        subscribe: bool,
    ) -> i32 {
        use _3tched_fs::fuse_fs::DuplexOpen;
        if plugin.len() > 128 || stream.len() > 128 || schema_hash.len() != 64 || control.len() != 36 {
            return libc::EINVAL;
        }
        let Ok(id) = uuid::Uuid::parse_str(control) else { return libc::EINVAL };
        let open = if subscribe { DuplexOpen::Subscribe(id) } else { DuplexOpen::Claim(id) };
        let Ok(state) = self.registry.state(&header) else { return libc::EACCES };
        let Ok(mut slot) = state.duplex.try_lock() else {
            return libc::EBUSY;
        };
        if slot.is_some() {
            return libc::EALREADY;
        }
        let caller = match state.identity.caller().await {
            Ok(caller) => caller,
            Err(_) => return libc::EACCES,
        };
        let (pinned, declaration) = match self.runtime.pinned_duplex_stream(plugin, stream) {
            Ok(declaration) => declaration,
            Err(_) => return libc::ENOENT,
        };
        if pinned.schema_hash != schema_hash {
            return libc::ESTALE;
        }
        let declaration = _3tched_fs::model::duplex_from_sealed(declaration);
        let accepted = tokio::select! {
            biased;
            _ = state.disconnected() => return libc::EPIPE,
            accepted = crate::runtime_fuse::accept_caller_duplex(
                &self.runtime,
                caller,
                plugin,
                stream,
                schema_hash,
                &declaration,
                open,
            ) => accepted,
        };
        match accepted {
            Ok(endpoint) => {
                *slot = Some(endpoint);
                0
            }
            Err(error) => error.errno(),
        }
    }

    /// Transport metadata on this sender's open descriptor only. A second
    /// request cannot replace the original handshake or bind a different fd.
    async fn bind_duplex_tls(&self, #[zbus(header)] header: Header<'_>, selection: Vec<u8>) -> i32 {
        let Some(info) = _3tched_fs::mounted::NegotiatedTls::decode(&selection) else {
            return libc::EINVAL;
        };
        let Ok(state) = self.registry.state(&header) else { return libc::EACCES };
        let Some(endpoint) = state.duplex.lock().await.clone() else { return libc::EBADF };
        match endpoint.bind_tls(info).await {
            Ok(()) => {
                tracing::info!("CallerV1.BindDuplexTls accepted negotiated TLS");
                0
            }
            Err(error) => error.errno(),
        }
    }

    async fn read_duplex(&self, #[zbus(header)] header: Header<'_>, maximum: u64) -> (i32, Vec<u8>, bool) {
        let maximum = match usize::try_from(maximum) {
            Ok(maximum) => maximum,
            Err(_) => return (libc::EFBIG, Vec::new(), false),
        };
        let Ok(state) = self.registry.state(&header) else { return (libc::EACCES, Vec::new(), false) };
        let endpoint = {
            let Ok(slot) = state.duplex.try_lock() else {
                return (libc::EBUSY, Vec::new(), false);
            };
            let Some(endpoint) = slot.as_ref() else {
                return (libc::EBADF, Vec::new(), false);
            };
            endpoint.clone()
        };
        match endpoint.read(maximum).await {
            Ok((bytes, eof)) => (0, bytes, eof),
            Err(error) => {
                endpoint.abort();
                (error.errno(), Vec::new(), false)
            }
        }
    }

    async fn write_duplex(&self, #[zbus(header)] header: Header<'_>, bytes: Vec<u8>) -> (i32, u64) {
        let Ok(state) = self.registry.state(&header) else { return (libc::EACCES, 0) };
        let endpoint = {
            let Ok(slot) = state.duplex.try_lock() else {
                return (libc::EBUSY, 0);
            };
            let Some(endpoint) = slot.as_ref() else {
                return (libc::EBADF, 0);
            };
            endpoint.clone()
        };
        match endpoint.write(&bytes).await {
            Ok(written) => (0, written as u64),
            Err(error) => {
                endpoint.abort();
                (error.errno(), 0)
            }
        }
    }

    async fn shutdown_duplex_write(&self, #[zbus(header)] header: Header<'_>) -> i32 {
        let Ok(state) = self.registry.state(&header) else { return libc::EACCES };
        let endpoint = {
            let Ok(slot) = state.duplex.try_lock() else {
                return libc::EBUSY;
            };
            let Some(endpoint) = slot.as_ref() else {
                return libc::EBADF;
            };
            endpoint.clone()
        };
        match endpoint.shutdown_write().await {
            Ok(()) => 0,
            Err(error) => {
                endpoint.abort();
                error.errno()
            }
        }
    }

    async fn abort_duplex(&self, #[zbus(header)] header: Header<'_>) -> i32 {
        let Ok(state) = self.registry.state(&header) else { return libc::EACCES };
        let Some(endpoint) = state.duplex.lock().await.take() else {
            return libc::EBADF;
        };
        endpoint.abort();
        0
    }

    /// Event-driven revocation/expiry notification for a remote FUSE poller.
    async fn wait_duplex_end(&self, #[zbus(header)] header: Header<'_>) -> i32 {
        let Ok(state) = self.registry.state(&header) else { return libc::EACCES };
        let endpoint = {
            let slot = state.duplex.lock().await;
            let Some(endpoint) = slot.as_ref() else {
                return libc::EBADF;
            };
            endpoint.clone()
        };
        tokio::select! {
            biased;
            _ = state.disconnected() => libc::EPIPE,
            _ = endpoint.wait_ended() => libc::ECONNABORTED,
        }
    }

    /// Host root only: bind this sender to one named session.
    async fn bind(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        session_id: &str,
    ) -> zbus::fdo::Result<bool> {
        self.registry.bind(connection, &header, Some(session_id)).await
    }

    /// Bind this sender to the committed native container it runs in.
    async fn bind_current_container(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<bool> {
        self.registry.bind(connection, &header, None).await
    }

    /// Prepare one bridge-registered provider-only turn. The sender must
    /// already be host-root-bound to the exact forwarded SID1 session.
    async fn prepare_native_generation(
        &self,
        #[zbus(header)] header: Header<'_>,
        token: &str,
        credential: &str,
        native_session_id: &str,
        agent_alias: &str,
        provider: &str,
        model: &str,
    ) -> zbus::fdo::Result<bool> {
        let state = self.registry.state(&header)?;
        let caller = state.gateway_caller().await?;
        crate::native_generation_admission::prepare(
            token,
            credential,
            native_session_id,
            agent_alias,
            provider,
            model,
            &caller,
        )
        .await
        .map_err(native_generation_denial)?;
        Ok(true)
    }

    /// Consume the prepared turn exactly once immediately before provider
    /// egress, while revalidating the same pidfd-backed caller identity.
    async fn commit_native_generation(
        &self,
        #[zbus(header)] header: Header<'_>,
        token: &str,
        native_session_id: &str,
        agent_alias: &str,
        provider: &str,
        model: &str,
    ) -> zbus::fdo::Result<bool> {
        let state = self.registry.state(&header)?;
        let caller = state.gateway_caller().await?;
        crate::native_generation_admission::commit(
            token,
            native_session_id,
            agent_alias,
            provider,
            model,
            &caller,
        )
        .map_err(native_generation_denial)?;
        Ok(true)
    }
}

fn binding_denial(error: anyhow::Error) -> zbus::fdo::Error {
    tracing::warn!(%error, "caller identity binding refused");
    zbus::fdo::Error::AccessDenied("caller identity binding refused".into())
}

fn native_generation_denial(error: anyhow::Error) -> zbus::fdo::Error {
    tracing::warn!(%error, "native generation admission refused");
    zbus::fdo::Error::AccessDenied("native generation admission refused".into())
}

/// A hosted mount has no guest bus connection. Keep its verified caller
/// private and transfer it once to the bus handler for this exact operation.
/// The caller is never derived from an operation ID supplied by a guest.
#[derive(Default)]
pub(crate) struct MountedLogin {
    bus: std::sync::OnceLock<std::sync::Weak<zbus::Connection>>,
    pending: Mutex<HashMap<uuid::Uuid, (VerifiedCaller, oneshot::Sender<RuntimeResult>)>>,
}

struct LoginRegistration<'a>(&'a MountedLogin, uuid::Uuid);

impl Drop for LoginRegistration<'_> {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.0.pending.lock() {
            pending.remove(&self.1);
        }
    }
}

impl MountedLogin {
    pub(crate) async fn invoke(
        &self,
        caller: VerifiedCaller,
        arguments: serde_json::Value,
        operation: uuid::Uuid,
    ) -> Result<RuntimeResult, RuntimeError> {
        let unavailable = || RuntimeError::denied("mounted TLS login unavailable").at_operation(operation);
        let bus = self.bus.get().and_then(std::sync::Weak::upgrade).ok_or_else(unavailable)?;
        let (send, mut receive) = oneshot::channel();
        {
            let mut pending = self.pending.lock().map_err(|_| unavailable())?;
            if pending.len() >= MAX_IN_FLIGHT_CALLS || pending.contains_key(&operation) {
                return Err(unavailable());
            }
            pending.insert(operation, (caller, send));
        }
        let _registration = LoginRegistration(self, operation);
        let unknown = || RuntimeError::unknown(anyhow::anyhow!("TLS login receipt unavailable"))
            .at_operation(operation);
        let wire = _3tched_fs::dispatch::plugin_call(
            &bus, TLS, LOGIN, &arguments, &operation.to_string(),
        ).await.map_err(|_| unknown())?;
        // The handler sends the private result before replying. Neither
        // channel alone authorizes publication of a route.
        let completed = receive.try_recv().map_err(|_| unknown())?;
        let receipt: MethodExecutionReceipt = serde_json::from_value(wire).map_err(|_| unknown())?;
        if receipt != completed.receipt || receipt.operation_id != operation.to_string() {
            return Err(unknown());
        }
        tracing::info!(event_id = receipt.terminal_event_id, "PluginV1.CallWithOperationId tls.login confirmed");
        Ok(completed)
    }
}

struct BusPlugin {
    plugin_id: String,
    runtime: Arc<Runtime>,
    registry: Registry,
    calls: Arc<Semaphore>,
}

#[zbus::interface(name = "org.opdbus.v1.PluginV1")]
impl BusPlugin {
    async fn authorize_method(&self, #[zbus(header)] header: Header<'_>, method: &str, capability: &str) -> zbus::fdo::Result<bool> {
        let state = self.registry.state(&header)?;
        let caller = state.identity.caller().await.map_err(binding_denial)?;
        let (_, declaration) = match self.runtime.pinned_method(&self.plugin_id, method) {
            Ok(declaration) => declaration,
            Err(_) => return Ok(false),
        };
        if capability.is_empty() || declaration.required_capability.as_deref() != Some(capability) {
            return Ok(false);
        }
        Ok(self
            .runtime
            .authorize_mounted_method(&caller, &self.plugin_id, method)
            .await
            .is_ok())
    }

    /// What a call this sender has running here has published so far (a chat
    /// turn's live UI message stream parts, `chat_stream::snapshot`): the same
    /// document a bridge-hosted mount serves on the turn's `call` file. Empty
    /// while nothing is published. Only the sender whose `CallWithOperationId`
    /// is running for this plugin and operation id is answered.
    async fn read_progress(&self, #[zbus(header)] header: Header<'_>, operation_id: &str) -> zbus::fdo::Result<Vec<u8>> {
        let operation = canonical_operation_id(operation_id)?;
        let state = self.registry.state(&header)?;
        let denied = || zbus::fdo::Error::AccessDenied("no authorized running call on this connection".into());
        let method = state.running.lock()
            .map_err(|_| zbus::fdo::Error::Failed("sender state poisoned".into()))?
            .get(&(self.plugin_id.clone(), operation)).cloned().ok_or_else(denied)?;
        let caller = state.identity.caller().await.map_err(binding_denial)?;
        self.runtime.authorize_mounted_method(&caller, &self.plugin_id, &method).await
            .map_err(|_| denied())?;
        let context = self.runtime.execution_context(&caller, &self.plugin_id, &method, operation)
            .map_err(|_| denied())?;
        let record = self.runtime.tracker().get_execution(&context, operation_id).await;
        if !record.is_some_and(|r| r.status == op_execution_tracker::ExecutionStatus::Running
            && r.context.tool_name == context.tool_name) {
            return Ok(Vec::new());
        }
        Ok(crate::chat_stream::snapshot(operation).unwrap_or_default())
    }

    async fn call_with_operation_id(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        method: &str,
        arguments: &str,
        operation_id: &str,
    ) -> zbus::fdo::Result<String> {
        let operation = canonical_operation_id(operation_id)?;
        if arguments.len() > MAX_METHOD_ARGUMENT_BYTES {
            return Err(zbus::fdo::Error::InvalidArgs(
                "method arguments exceed byte bound".into(),
            ));
        }
        let arguments: serde_json::Value = serde_json::from_str(arguments)
            .map_err(|_| zbus::fdo::Error::InvalidArgs("method arguments are not JSON".into()))?;
        let own_sender = connection.unique_name().is_some_and(|own| header.sender() == Some(own));
        let mut sender_state = None;
        let (mut caller, login, tls) = if own_sender {
            let denied = || zbus::fdo::Error::AccessDenied("mounted TLS login required".into());
            if self.plugin_id != TLS || method != LOGIN || arguments != serde_json::json!({}) {
                return Err(denied());
            }
            let (caller, send) = self.runtime.fuse_calls().tls_login.pending.lock()
                .map_err(|_| denied())?.remove(&operation).ok_or_else(denied)?;
            (caller, Some(send), None)
        } else {
            let state = self.registry.state(&header)?;
            let caller = state.identity.caller().await.map_err(binding_denial)?;
            let stream = if self.plugin_id == TLS && method == "get_connection" {
                Some(state.duplex.lock().await.clone().ok_or_else(||
                    zbus::fdo::Error::AccessDenied("current mounted TLS stream required".into())
                )?)
            } else { None };
            let mut caller = caller;
            if crate::ui_decision::is_decision(&self.plugin_id, method) {
                // Only this sender's own live connection can carry a decision.
                let denied = || zbus::fdo::Error::AccessDenied("live browser connection required".into());
                let endpoint = state.duplex.lock().await.clone().ok_or_else(denied)?;
                let carrier = endpoint.decision_carrier().await.ok_or_else(denied)?;
                caller.ui_decision = Some(crate::ui_decision::UiDecisionProof { operation, carrier });
            }
            if crate::desktop_provider::is_attachment(&self.plugin_id, method) {
                // Only this sender's own live connection can carry its provider.
                let denied = || zbus::fdo::Error::AccessDenied("live provider connection required".into());
                let endpoint = state.duplex.lock().await.clone().ok_or_else(denied)?;
                let carrier = endpoint.decision_carrier().await.ok_or_else(denied)?;
                caller.provider_attachment = Some(crate::desktop_provider::ProviderProof { operation, carrier });
            }
            sender_state = Some(state);
            (caller, None, stream)
        };
        if let Some(stream) = &tls {
            let denied = || zbus::fdo::Error::AccessDenied("current mounted TLS stream required".into());
            let info = stream.tls_selection().await.ok_or_else(denied)?;
            caller.tls_connection = Some((operation, info));
        }
        let permit = self.calls.clone().try_acquire_owned().map_err(|_| {
            zbus::fdo::Error::LimitsExceeded("plugins bus runtime is busy or stopping".into())
        })?;
        // While it runs, this sender may read what the call publishes.
        let key = (self.plugin_id.clone(), operation);
        let _running = match &sender_state {
            Some(state) => {
                let mut running = state.running.lock()
                    .map_err(|_| zbus::fdo::Error::Failed("sender state poisoned".into()))?;
                match running.entry(key.clone()) {
                    std::collections::hash_map::Entry::Vacant(slot) => { slot.insert(method.to_owned()); }
                    std::collections::hash_map::Entry::Occupied(_) => {
                        return Err(zbus::fdo::Error::InvalidArgs("operation ID is already running".into()));
                    }
                }
                drop(running);
                Some(RunningCall(state, key))
            }
            None => None,
        };
        let runtime = self.runtime.clone();
        let plugin_id = self.plugin_id.clone();
        let method_owned = method.to_owned();
        // Dropping a D-Bus request or its connection must not drop an admitted
        // backend future. The runtime's durable pending record survives process
        // shutdown; no timeout/cancellation is certified as before-effect.
        let execution = tokio::spawn(async move {
            let _permit = permit;
            runtime
                .call(caller, &plugin_id, &method_owned, arguments, operation)
                .await
        });
        let completed = execution
            .await
            .map_err(|_| unknown_outcome(operation, "runtime worker ended"))?
            .map_err(|error| runtime_error(error, operation))?;
        completed
            .receipt
            .validate_attribution(&self.plugin_id, method)
            .map_err(|_| unknown_outcome(operation, "runtime receipt is invalid"))?;
        if completed.receipt.operation_id != operation_id {
            return Err(unknown_outcome(
                operation,
                "runtime receipt operation mismatch",
            ));
        }
        // Includes the original native peer proof, an exact committed refresh
        // transition when applicable, and the current sealed-method grant.
        self.runtime
            .revalidate_result(&completed, &self.plugin_id, method)
            .await
            .map_err(|error| runtime_error(error, operation))?;
        if let Some(stream) = tls && stream.tls_selection().await.is_none() {
            return Err(zbus::fdo::Error::AccessDenied("TLS stream ended".into()));
        }
        if crate::ui_decision::is_decision(&self.plugin_id, method)
            && let Some(proposal) = crate::ui_decision::accepted(&completed.result)
        {
            // Disposition only on this reply; the release runs separately.
            let mut requester = completed.disclosure_caller.clone();
            requester.ui_decision = None;
            tokio::spawn(crate::ui_decision::readmit(self.runtime.clone(), requester, proposal));
        }
        let wire = receipt_wire(&completed.receipt).map_err(|_| {
            unknown_outcome(
                operation,
                "runtime receipt cannot be encoded within its byte bound",
            )
        })?;
        if let Some(send) = login {
            send.send(completed).map_err(|_| unknown_outcome(operation, "mounted login ended"))?;
        } else if self.plugin_id == "json_render" && method == "list_components" {
            tracing::info!(event_id = completed.receipt.terminal_event_id,
                "PluginV1.CallWithOperationId json_render.list_components completed");
        }
        Ok(wire)
    }
}

fn receipt_wire(receipt: &MethodExecutionReceipt) -> Result<String> {
    struct BoundedJson(Vec<u8>);
    impl std::io::Write for BoundedJson {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_METHOD_RECEIPT_BYTES.saturating_sub(self.0.len()) {
                return Err(std::io::Error::other("method receipt byte bound"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut encoded = BoundedJson(Vec::new());
    serde_json::to_writer(&mut encoded, receipt)?;
    Ok(String::from_utf8(encoded.0)?)
}

fn canonical_operation_id(text: &str) -> zbus::fdo::Result<uuid::Uuid> {
    let id = uuid::Uuid::parse_str(text)
        .map_err(|_| zbus::fdo::Error::InvalidArgs("operation ID is not a UUID".into()))?;
    if id.to_string() != text {
        return Err(zbus::fdo::Error::InvalidArgs(
            "operation ID is not canonical".into(),
        ));
    }
    Ok(id)
}

fn unknown_outcome(operation: uuid::Uuid, reason: &'static str) -> zbus::fdo::Error {
    zbus::fdo::Error::Failed(format!(
        "outcome_unknown; operation_id={operation}; {reason}; do not retry automatically"
    ))
}

fn runtime_error(error: RuntimeError, operation: uuid::Uuid) -> zbus::fdo::Error {
    // Backend diagnostics can contain private arguments or credentials. Only
    // the canonical classification and caller's operation locator cross here.
    if error.outcome_unknown() {
        let related = error.related_operation_ids().join(",");
        zbus::fdo::Error::Failed(format!(
            "outcome_unknown; operation_id={operation}; related_operation_ids={related}; canonical execution did not establish disclosure; do not retry automatically"
        ))
    } else if error.is_pending_confirmation() {
        zbus::fdo::Error::AccessDenied(format!("{error}; not executed; operation_id={operation}"))
    } else if error.is_denied() {
        // A typed denial carries the owner's own words, which are static text:
        // "wrong mode" must not read like "store down".
        zbus::fdo::Error::AccessDenied(format!("{}; operation_id={operation}", error.message()))
    } else if error.failed_before_effect() {
        zbus::fdo::Error::NotSupported(format!(
            "method_failed_before_effect; operation_id={operation}"
        ))
    } else if error.is_unsupported() {
        zbus::fdo::Error::NotSupported(format!("method not admitted; operation_id={operation}"))
    } else {
        unknown_outcome(operation, "canonical runtime failed")
    }
}


/// The bridge's live seat on the plugins bus. Shutdown stops admissions;
/// already dispatched runtime calls finish independently and keep their
/// durable receipt/unknown-outcome semantics.
pub(crate) struct PluginBusServer {
    address: String,
    calls: Arc<Semaphore>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<()>>>,
}

impl PluginBusServer {
    pub(crate) fn address(&self) -> &str {
        &self.address
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Cancellation-safe supervision for the main startup owner's select!.
    /// Keep the handle in the guard while pending; remove it only after its
    /// result is consumed so shutdown never polls a completed handle twice.
    pub(crate) async fn terminated(&mut self) -> Result<()> {
        let outcome = self
            .task
            .as_mut()
            .context("plugins bus seat has already terminated")?
            .await;
        self.task.take();
        self.calls.close();
        match outcome {
            Ok(Ok(())) => anyhow::bail!("plugins bus seat stopped unexpectedly"),
            Ok(Err(error)) => Err(error).context("plugins bus seat stopped unexpectedly"),
            Err(error) => Err(error).context("plugins bus seat owner failed"),
        }
    }

    pub(crate) fn begin_shutdown(&mut self) {
        self.calls.close();
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    pub(crate) async fn shutdown(mut self) -> Result<()> {
        self.begin_shutdown();
        if let Some(task) = self.task.as_mut() {
            let outcome = task.await;
            self.task.take();
            outcome.context("plugins bus seat worker failed")??;
        }
        Ok(())
    }
}

impl Drop for PluginBusServer {
    fn drop(&mut self) {
        self.calls.close();
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub(crate) async fn start(runtime: Arc<Runtime>) -> Result<PluginBusServer> {
    ensure!(
        nix::unistd::geteuid().is_root(),
        "the plugins bus seat requires host root"
    );
    let host = Arc::new(ProcessIdentity::current()?);
    let catalog_dir = std::env::var_os("OP_BLOB_CATALOG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(op_blob::catalog::DEFAULT_SHM_DIR));
    let registry = Registry {
        senders: Default::default(),
        rendezvous: Default::default(),
        host,
        catalog_dir,
        state_dir: op_core::projection_shm::shm_state_dir(),
        identity_store: runtime.identity_store().clone(),
    };
    let address = std::env::var("OPDBUS_PLUGIN_BUS_ADDRESS")
        .unwrap_or_else(|_| DEFAULT_PLUGIN_BUS_ADDRESS.to_owned());
    let calls = Arc::new(Semaphore::new(MAX_IN_FLIGHT_CALLS));
    let mut builder = zbus::connection::Builder::address(address.as_str())?.serve_at(
        CALLER_OBJECT_PATH,
        CallerSession {
            registry: registry.clone(),
            runtime: runtime.clone(),
        },
    )?;
    for plugin in runtime.catalog().plugins() {
        let path = format!("/org/opdbus/v1/plugins/{}", plugin.id);
        zbus::zvariant::ObjectPath::try_from(path.as_str())?;
        builder = builder.serve_at(
            path,
            BusPlugin {
                plugin_id: plugin.id.clone(),
                runtime: runtime.clone(),
                registry: registry.clone(),
                calls: calls.clone(),
            },
        )?;
    }
    let connection = tokio::time::timeout(NEGOTIATION_TIMEOUT, builder.build())
        .await
        .context("plugins bus connection timed out")?
        .with_context(|| format!("connect to the plugins bus at {address}"))?;
    let connection = Arc::new(connection);
    let dbus = zbus::fdo::DBusProxy::new(&connection).await?;
    // Subscribe before taking the name so no departure goes unseen.
    let mut departures = dbus.receive_name_owner_changed().await?;
    let mut lost = dbus.receive_name_lost().await?;
    let reply = connection
        .request_name_with_flags(PLUGIN_BUS_NAME, zbus::fdo::RequestNameFlags::DoNotQueue.into())
        .await
        .with_context(|| format!("claim {PLUGIN_BUS_NAME}"))?;
    ensure!(
        matches!(reply, zbus::fdo::RequestNameReply::PrimaryOwner),
        "{PLUGIN_BUS_NAME} already has an owner"
    );
    runtime.fuse_calls().tls_login.bus.set(Arc::downgrade(&connection))
        .map_err(|_| anyhow::anyhow!("plugins bus already registered for TLS login"))?;
    let active_calls = calls.clone();
    let (stop, mut stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _connection = connection;
        loop {
            tokio::select! {
                biased;
                _ = &mut stopped => break,
                signal = lost.next() => {
                    let signal = signal.context("plugins bus closed")?;
                    if signal.args()?.name() == PLUGIN_BUS_NAME {
                        anyhow::bail!("lost {PLUGIN_BUS_NAME} on the plugins bus");
                    }
                }
                signal = departures.next() => {
                    let signal = signal.context("plugins bus closed")?;
                    let args = signal.args()?;
                    if args.new_owner().is_none() && args.name().starts_with(':') {
                        registry.forget(args.name().as_str());
                    }
                }
            }
        }
        active_calls.close();
        Ok(())
    });
    Ok(PluginBusServer {
        address,
        calls,
        stop: Some(stop),
        task: Some(task),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_locators_are_canonical_without_rewriting_client_input() {
        let id = "12345678-9abc-4def-8123-0123456789ab";
        assert_eq!(canonical_operation_id(id).unwrap().to_string(), id);
        assert!(canonical_operation_id(&id.to_uppercase()).is_err());
        assert!(canonical_operation_id(&id.replace('-', "")).is_err());
        assert!(canonical_operation_id("not-an-operation").is_err());
    }

    #[test]
    fn uncertainty_keeps_correlation_and_never_promises_safe_retry() {
        let id = uuid::Uuid::new_v4();
        let error = unknown_outcome(id, "runtime worker ended");
        assert!(matches!(error, zbus::fdo::Error::Failed(_)));
        let message = error.to_string();
        assert!(message.contains(&format!("operation_id={id}")));
        assert!(message.contains("do not retry automatically"));
    }
}
