//! Descriptor table for schema-derived opaque duplex byte streams.
//!
//! A read-only open subscribes to pushes. A read-write open claims a
//! connection only after a notice reached this mount's consumer.
//! The serialized FUSE dispatcher never waits for a browser
//! connection. Every I/O operation revalidates the route locally or at the
//! bridge and preserves the exact mounted identity and capability.

use super::*;

use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

use crate::mounted::{BEGIN_DESKTOP, BIND_DESKTOP};

/// A challenge must go from the accepted carrier to the empty call and
/// back to the *same* carrier. The response is not the operation ID.
#[derive(Default)]
enum Pairing {
    #[default]
    Unused,
    Issued { challenge: Uuid, deadline: Instant },
    Paired { challenge: Uuid, deadline: Instant, call: u64 },
    Spent,
}

impl Pairing {
    fn begin(&mut self, now: Instant) -> Result<Uuid, i32> {
        if !matches!(self, Self::Unused) {
            return Err(EACCES);
        }
        let challenge = Uuid::new_v4();
        // Pairing precedes the host call's admission (JEV and grant checks),
        // which regularly takes longer than five seconds on a cold open. The
        // guest door's own pending budget is 30 seconds.
        *self = Self::Issued { challenge, deadline: now + Duration::from_secs(30) };
        Ok(challenge)
    }

    fn pair(&mut self, presented: Uuid, call: u64, now: Instant) -> Result<Uuid, i32> {
        let Self::Issued { challenge, deadline } = *self else { return Err(EACCES) };
        if challenge != presented || now >= deadline {
            return Err(EACCES);
        }
        let challenge = Uuid::new_v4();
        *self = Self::Paired { challenge, deadline, call };
        Ok(challenge)
    }

    fn finish(&mut self, presented: Uuid, now: Instant) -> Result<(u64, Instant), i32> {
        let Self::Paired { challenge, deadline, call } = *self else { return Err(EACCES) };
        if challenge != presented || now >= deadline {
            return Err(EACCES);
        }
        *self = Self::Spent;
        Ok((call, deadline))
    }
}

struct Entry {
    ino: u64,
    uid: u32,
    descriptor: Uuid,
    subscription: Option<Subscription>,
    plugin: String,
    stream: String,
    declaration: crate::model::DuplexStreamDecl,
    executor: Option<Arc<dyn LocalExecutor>>,
    endpoint: Arc<dyn BoundDuplexStream>,
    read_eof: bool,
    write_shutdown: bool,
    desktop: Pairing,
    _buffers: Charge,
    _slot: Charge,
}

struct Subscription {
    id: Uuid,
    delivered: bool,
}

struct TlsRead {
    operation: Uuid,
    endpoint: std::sync::Weak<dyn BoundDuplexStream>,
    info: crate::mounted::NegotiatedTls,
}

impl BoundLocalCall for TlsRead {
    fn operation_id(&self) -> Uuid { self.operation }

    fn call(
        self: Box<Self>, plugin: String, method: String,
        _declaration: crate::model::MethodDecl, arguments: Value,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send>> {
        Box::pin(async move {
            if plugin != "tls" || method != "get_connection" || arguments != serde_json::json!({}) {
                return Err(CallError::Refused("invalid TLS descriptor operation".into()));
            }
            let endpoint = self.endpoint.upgrade()
                .ok_or_else(|| CallError::Refused("TLS stream closed".into()))?;
            endpoint.read_tls(self.info, self.operation).await
        })
    }
}

/// One human decision, executed only through the open browser carrier that
/// received the proposal. The operation ID is allocated here, never by the
/// caller, and the endpoint is weak: a closed connection cannot decide.
struct ProposalDecision {
    operation: Uuid,
    endpoint: std::sync::Weak<dyn BoundDuplexStream>,
}

impl BoundLocalCall for ProposalDecision {
    fn operation_id(&self) -> Uuid { self.operation }

    fn call(
        self: Box<Self>, plugin: String, method: String,
        _declaration: crate::model::MethodDecl, arguments: Value,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send>> {
        Box::pin(async move {
            if plugin != crate::mounted::proposal::PLUGIN || method != crate::mounted::proposal::DECIDE {
                return Err(CallError::Refused("invalid proposal decision descriptor".into()));
            }
            let endpoint = self.endpoint.upgrade()
                .ok_or_else(|| CallError::Refused("browser carrier closed".into()))?;
            endpoint.decide_ui_proposal(arguments, self.operation).await
        })
    }
}

/// One Linux provider attachment step, bound like a proposal decision.
struct ProviderAttachment {
    operation: Uuid,
    endpoint: std::sync::Weak<dyn BoundDuplexStream>,
}

impl BoundLocalCall for ProviderAttachment {
    fn operation_id(&self) -> Uuid { self.operation }

    fn call(
        self: Box<Self>, plugin: String, method: String,
        _declaration: crate::model::MethodDecl, arguments: Value,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send>> {
        Box::pin(async move {
            if !crate::mounted::provider::is_attachment(&plugin, &method) {
                return Err(CallError::Refused("invalid provider attachment descriptor".into()));
            }
            let endpoint = self.endpoint.upgrade()
                .ok_or_else(|| CallError::Refused("browser carrier closed".into()))?;
            endpoint.attach_provider(method, arguments, self.operation).await
        })
    }
}

#[derive(Default)]
pub(super) struct Files {
    table: Arc<Mutex<HashMap<u64, Entry>>>,
    rt: Option<tokio::runtime::Handle>,
}

impl Files {
    pub(super) fn new() -> Self {
        Self {
            rt: tokio::runtime::Handle::try_current().ok(),
            ..Self::default()
        }
    }

    fn is_node(node: &Node) -> bool {
        matches!(node.kind, NodeKind::DuplexStream { .. })
    }

    pub(super) fn contains(&self, ino: u64, fh: u64) -> bool {
        self.table
            .lock()
            .get(&fh)
            .is_some_and(|entry| entry.ino == ino)
    }

    fn remove(&self, ino: u64, fh: u64) -> Option<Entry> {
        let mut table = self.table.lock();
        if table.get(&fh).is_some_and(|entry| entry.ino == ino) {
            table.remove(&fh)
        } else {
            None
        }
    }

    pub(super) fn abort_all(&self) {
        let entries = self.table.lock().drain().map(|(_, entry)| entry).collect::<Vec<_>>();
        for entry in entries {
            entry.endpoint.abort();
        }
    }
}

fn io_errno(error: &std::io::Error) -> i32 {
    match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted => EAGAIN,
        std::io::ErrorKind::BrokenPipe => libc::EPIPE,
        std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::NotConnected => libc::ECONNRESET,
        _ => error.raw_os_error().unwrap_or(EIO),
    }
}

impl TypedFuse {
    pub(super) fn is_duplex(&self, ino: u64) -> bool {
        self.namespace.node(ino).is_some_and(Files::is_node)
    }

    pub(super) fn duplex_open(&mut self, ino: u64, uid: u32, flags: i32, reply: ReplyOpen) {
        let access = flags & libc::O_ACCMODE;
        if !matches!(access, libc::O_RDONLY | libc::O_RDWR) || !self.caller_allowed(uid) {
            reply.error(EACCES);
            return;
        }
        let Some(Node {
            kind: NodeKind::DuplexStream { plugin_id, stream },
            ..
        }) = self.namespace.node(ino).cloned()
        else {
            reply.error(EINVAL);
            return;
        };
        let transport = match self.route.clone() {
            Some(CallRoute::Local(executor)) => Some((Some(executor), None)),
            Some(CallRoute::Bus { address, session }) => Some((None, Some((address, session)))),
            _ => None,
        };
        let Some((executor, socket)) = transport else {
            reply.error(EACCES);
            return;
        };
        let Some(schema_hash) = self.namespace.source_schema_hashes.get(&plugin_id).cloned() else {
            reply.error(ESTALE);
            return;
        };
        let declaration = match dispatch::duplex_stream_decl(
            &self.store,
            &self.namespace.target,
            &plugin_id,
            &stream,
        ) {
            Ok(declaration) => declaration,
            Err(_) => {
                reply.error(ESTALE);
                return;
            }
        };
        if let Some(executor) = &executor {
            if executor
                .authorize_duplex(&plugin_id, &stream, &declaration)
                .is_err()
            {
                reply.error(EACCES);
                return;
            }
        }
        let Some(rt) = self.duplex.rt.clone() else {
            reply.error(EIO);
            return;
        };
        let buffer_bytes = match usize::try_from(declaration.buffer_bytes)
            .ok()
            .and_then(|bytes| bytes.checked_mul(2))
        {
            Some(bytes) => bytes,
            None => {
                reply.error(libc::EFBIG);
                return;
            }
        };
        let buffers = match self.budget.take(buffer_bytes, TOTAL_LIMIT) {
            Ok(charge) => charge,
            Err(error) => {
                reply.error(error);
                return;
            }
        };
        let slot = match self.slots.take(1, HANDLE_LIMIT) {
            Ok(charge) => charge,
            Err(error) => {
                reply.error(error);
                return;
            }
        };
        let fh = self.next_handle();
        let table = Arc::downgrade(&self.duplex.table);
        // A remote read pump may already have buffered a notice. Only a
        // successful FUSE read makes it available for a claim. A new mount
        // cannot inherit the previous mount's outstanding notice.
        let open = {
            let mut entries = self.duplex.table.lock();
            let current = entries.values_mut().filter(|entry| entry.ino == ino)
                .find_map(|entry| Some((entry.uid, entry.subscription.as_mut()?)));
            match current {
                Some((owner, control)) if access == libc::O_RDWR && owner == uid
                    && control.delivered => {
                    // Reserve the one notice before dispatch. The pump may
                    // publish another while the previous open is in flight.
                    control.delivered = false;
                    DuplexOpen::Claim(control.id)
                }
                Some(_) => {
                    reply.error(EBUSY);
                    return;
                }
                // Deployed guests also use O_RDWR for the initial open.
                None => DuplexOpen::Subscribe(Uuid::new_v4()),
            }
        };
        rt.spawn(async move {
            let accepted = if let Some(executor) = &executor {
                executor
                    .accept_duplex(&plugin_id, &stream, &schema_hash, &declaration, open)
                    .await
            } else if let Some((path, session)) = socket {
                dispatch::duplex_over_bus(
                    &path,
                    &session,
                    &plugin_id,
                    &stream,
                    &schema_hash,
                    &declaration,
                    open,
                )
                .await
            } else {
                Err(CallError::Refused(
                    "duplex stream transport is unavailable".into(),
                ))
            };
            let endpoint = match accepted {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    reply.error(error.errno());
                    return;
                }
            };
            // `accept_duplex` performs the post-wait revalidation immediately
            // before returning. Calling the synchronous authorization hook
            // here would nest a runtime inside this Tokio task.
            let Some(table) = table.upgrade() else {
                endpoint.abort();
                reply.error(ESTALE);
                return;
            };
            let mut entries = table.lock();
            let subscription = match open {
                DuplexOpen::Subscribe(id) => Some(Subscription { id, delivered: false }),
                DuplexOpen::Claim(id) => {
                    if !entries.values().any(|entry| {
                        entry.subscription.as_ref().is_some_and(|control| control.id == id)
                    }) {
                        drop(entries);
                        endpoint.abort();
                        reply.error(ESTALE);
                        return;
                    }
                    None
                }
            };
            entries.insert(
                fh,
                Entry {
                    ino,
                    uid,
                    descriptor: Uuid::new_v4(),
                    subscription,
                    plugin: plugin_id,
                    stream,
                    declaration,
                    executor,
                    endpoint: Arc::from(endpoint),
                    read_eof: false,
                    write_shutdown: false,
                    desktop: Pairing::Unused,
                    _buffers: buffers,
                    _slot: slot,
                },
            );
            drop(entries);
            reply.opened(
                fh,
                fuser::consts::FOPEN_DIRECT_IO
                    | fuser::consts::FOPEN_NONSEEKABLE
                    | fuser::consts::FOPEN_STREAM,
            );
        });
    }

    fn duplex_authorized(entry: &Entry) -> Result<(), i32> {
        if let Some(executor) = &entry.executor {
            executor
                .authorize_duplex(&entry.plugin, &entry.stream, &entry.declaration)
                .map_err(|_| EACCES)?;
        }
        entry.endpoint.authorize().map_err(|_| EACCES)
    }

    pub(super) fn duplex_getattr(&self, ino: u64, fh: u64, uid: u32, reply: ReplyAttr) {
        let table = self.duplex.table.lock();
        let Some(entry) = table.get(&fh).filter(|entry| entry.ino == ino) else {
            reply.error(EBADF);
            return;
        };
        if entry.uid != uid || Self::duplex_authorized(entry).is_err() {
            reply.error(EACCES);
            return;
        }
        match self.attr(self.namespace.node(ino).expect("duplex inode disappeared"), Some(0)) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(error) => reply.error(error),
        }
    }

    pub(super) fn duplex_read(
        &self,
        ino: u64,
        fh: u64,
        uid: u32,
        size: usize,
        reply: ReplyData,
    ) {
        let mut table = self.duplex.table.lock();
        let Some(entry) = table.get_mut(&fh).filter(|entry| entry.ino == ino) else {
            reply.error(EBADF);
            return;
        };
        if entry.uid != uid || Self::duplex_authorized(entry).is_err() {
            entry.endpoint.abort();
            reply.error(EACCES);
            return;
        }
        let maximum = usize::try_from(entry.declaration.max_chunk_bytes).unwrap_or(0);
        if maximum == 0 {
            entry.endpoint.abort();
            reply.error(ESTALE);
            return;
        }
        if size == 0 {
            reply.data(&[]);
            return;
        }
        let mut bytes = vec![0; size.min(maximum)];
        match entry.endpoint.read(&mut bytes) {
            Ok(read) => {
                bytes.truncate(read);
                if read == 0 {
                    entry.read_eof = true;
                } else if let Some(control) = entry.subscription.as_mut() {
                    control.delivered = true;
                }
                reply.data(&bytes);
            }
            Err(error) => reply.error(io_errno(&error)),
        }
    }

    pub(super) fn duplex_write(
        &self,
        ino: u64,
        fh: u64,
        uid: u32,
        data: &[u8],
        reply: ReplyWrite,
    ) {
        let mut table = self.duplex.table.lock();
        let Some(entry) = table.get_mut(&fh).filter(|entry| entry.ino == ino) else {
            reply.error(EBADF);
            return;
        };
        if entry.uid != uid || Self::duplex_authorized(entry).is_err() {
            entry.endpoint.abort();
            reply.error(EACCES);
            return;
        }
        if entry.write_shutdown {
            reply.error(libc::EPIPE);
            return;
        }
        if data.len() > usize::try_from(entry.declaration.max_chunk_bytes).unwrap_or(0) {
            reply.error(libc::EFBIG);
            return;
        }
        match entry.endpoint.write(data) {
            Ok(written) => reply.written(written as u32),
            Err(error) => reply.error(io_errno(&error)),
        }
    }

    pub(super) fn pair_desktop(
        &self,
        ino: u64,
        fh: u64,
        uid: u32,
        flags: u32,
        input: &[u8],
        out_size: u32,
    ) -> Result<Uuid, i32> {
        if flags != 0 || out_size != 16 {
            return Err(EINVAL);
        }
        let challenge = Uuid::from_slice(input).map_err(|_| EINVAL)?;
        // Same order as the final carrier ioctl: table, then call, then gate.
        let mut table = self.duplex.table.lock();
        let mut file = self.open_files.get(&fh).ok_or(EBADF)?.lock();
        if file.node.ino != ino || file.uid != uid || !file.desktop_pairable() {
            return Err(EACCES);
        }
        let entry = table.values_mut().find(|entry| {
            matches!(entry.desktop, Pairing::Issued { challenge: issued, .. } if challenge == issued)
        }).ok_or(EACCES)?;
        if entry.uid != uid || entry.write_shutdown || entry.read_eof {
            return Err(EACCES);
        }
        entry.endpoint.authorize().map_err(|_| EACCES)?;
        let response = entry.desktop.pair(challenge, fh, Instant::now())?;
        file.desktop_paired = true;
        Ok(response)
    }

    fn desktop_ioctl(
        &self,
        entry: &mut Entry,
        cmd: u32,
        input: &[u8],
        out_size: u32,
    ) -> Result<Uuid, i32> {
        if entry.plugin != "browser_carrier" || entry.stream != "browser_tls"
            || entry.read_eof || entry.write_shutdown || entry.executor.is_none()
            || self.namespace.surface != crate::namespace::Surface::Our
        {
            return Err(libc::EOPNOTSUPP);
        }
        if out_size != 16 {
            return Err(EINVAL);
        }
        if cmd == BEGIN_DESKTOP && input.is_empty() {
            return entry.desktop.begin(Instant::now());
        }
        if cmd != BIND_DESKTOP {
            return Err(EINVAL);
        }
        let challenge = Uuid::from_slice(input).map_err(|_| EINVAL)?;
        let (fh, deadline) = entry.desktop.finish(challenge, Instant::now())?;
        let mut file = self.open_files.get(&fh).ok_or(EBADF)?.lock();
        if !file.desktop_open() || file.uid != entry.uid || !file.desktop_paired
            || file.dirty || file.bound_call.is_some() || file.completed.is_some()
            || file.running || !file.bytes.bytes.is_empty()
        {
            return Err(EACCES);
        }
        let instance = Uuid::parse_str(self.mount_instance_uuid().ok_or(ESTALE)?)
            .map_err(|_| ESTALE)?;
        let hash = self.namespace.source_schema_hashes.get(dispatch::DESKTOP_PLUGIN).ok_or(ESTALE)?;
        let declaration = dispatch::method_decl(
            &self.store, &self.namespace.target, dispatch::DESKTOP_PLUGIN, dispatch::DESKTOP_OPEN,
        ).map_err(|_| ESTALE)?;
        let exchange = DesktopExchange::charged(deadline, &self.budget)?;
        let prepared = entry.endpoint.prepare_desktop(instance, hash, &declaration, exchange.clone())
            .map_err(|error| error.errno())?;
        let operation = exchange.operation_id();
        if prepared.operation_id() != operation || !exchange.live() {
            exchange.close();
            return Err(EACCES);
        }
        file.bound_call = Some(prepared);
        file.desktop = Some(exchange);
        Ok(operation)
    }

    /// The caller's own open, authorized browser TLS connection, named by
    /// the descriptor ID only its holder can read with `tls::CARRIER`.
    fn live_carrier<'a>(
        table: &'a HashMap<u64, Entry>, id: Uuid, uid: u32,
    ) -> Result<&'a Entry, i32> {
        let entry = table.values().find(|entry| entry.descriptor == id).ok_or(ESTALE)?;
        if entry.uid != uid || entry.subscription.is_some() || entry.read_eof || entry.write_shutdown
            || entry.plugin != "browser_carrier" || entry.stream != "browser_tls"
        {
            return Err(EACCES);
        }
        Self::duplex_authorized(entry)?;
        Ok(entry)
    }

    /// Hand a confirmations publication the same live connection that will
    /// later carry the decision.
    pub(super) fn confirmation_carrier(&self, id: Uuid, uid: u32) -> Result<Arc<dyn BoundDuplexStream>, i32> {
        let table = self.duplex.table.lock();
        Ok(Self::live_carrier(&table, id, uid)?.endpoint.clone())
    }

    /// Bind an unwritten `gemma_brain.decide_ui_proposal` call file to the
    /// caller's live carrier before any argument byte is accepted.
    pub(super) fn bind_decision(
        &self, ino: u64, fh: u64, uid: u32, flags: u32, input: &[u8], out_size: u32,
    ) -> Result<(), i32> {
        if flags != 0 || out_size != 0 || input.len() != 16 { return Err(EINVAL); }
        let id = Uuid::from_slice(input).map_err(|_| EINVAL)?;
        let table = self.duplex.table.lock();
        let entry = Self::live_carrier(&table, id, uid)?;
        let mut file = self.open_files.get(&fh).ok_or(EBADF)?.lock();
        file.check(ino, uid, true)?;
        if !matches!(&file.node.kind, NodeKind::CallFile { plugin_id, method }
            if plugin_id == crate::mounted::proposal::PLUGIN && method == crate::mounted::proposal::DECIDE)
            || file.access != libc::O_RDWR || file.bound_call.is_some()
            || file.dirty || !file.bytes.bytes.is_empty()
        {
            return Err(EACCES);
        }
        file.bound_call = Some(Box::new(ProposalDecision {
            endpoint: Arc::downgrade(&entry.endpoint), operation: Uuid::new_v4(),
        }));
        Ok(())
    }

    pub(super) fn bind_provider(
        &self, ino: u64, fh: u64, uid: u32, flags: u32, input: &[u8], out_size: u32,
    ) -> Result<(), i32> {
        if flags != 0 || out_size != 0 || input.len() != 16 { return Err(EINVAL); }
        let id = Uuid::from_slice(input).map_err(|_| EINVAL)?;
        let table = self.duplex.table.lock();
        let entry = Self::live_carrier(&table, id, uid)?;
        let mut file = self.open_files.get(&fh).ok_or(EBADF)?.lock();
        file.check(ino, uid, true)?;
        if !matches!(&file.node.kind, NodeKind::CallFile { plugin_id, method }
            if crate::mounted::provider::is_attachment(plugin_id, method))
            || file.access != libc::O_RDWR || file.bound_call.is_some()
            || file.dirty || !file.bytes.bytes.is_empty()
        {
            return Err(EACCES);
        }
        file.bound_call = Some(Box::new(ProviderAttachment {
            endpoint: Arc::downgrade(&entry.endpoint), operation: Uuid::new_v4(),
        }));
        Ok(())
    }

    pub(super) fn bind_tls(
        &self, ino: u64, fh: u64, uid: u32, flags: u32, input: &[u8], out_size: u32,
    ) -> Result<(), i32> {
        if flags != 0 || out_size != 0 || input.len() != 24 { return Err(EINVAL); }
        let id = Uuid::from_slice(&input[..16]).map_err(|_| EINVAL)?;
        let info = crate::mounted::NegotiatedTls::decode(&input[16..]).ok_or(EINVAL)?;
        let table = self.duplex.table.lock();
        let entry = Self::live_carrier(&table, id, uid)?;
        let mut file = self.open_files.get(&fh).ok_or(EBADF)?.lock();
        file.check(ino, uid, true)?;
        if !matches!(&file.node.kind, NodeKind::CallFile { plugin_id, method }
            if plugin_id == "tls" && method == "get_connection")
            || file.access != libc::O_RDWR || file.bound_call.is_some()
            || file.dirty || !file.bytes.bytes.is_empty()
        {
            return Err(EACCES);
        }
        file.bound_call = Some(Box::new(TlsRead {
            endpoint: Arc::downgrade(&entry.endpoint), info, operation: Uuid::new_v4(),
        }));
        Ok(())
    }

    pub(super) fn duplex_ioctl(
        &self,
        ino: u64,
        fh: u64,
        uid: u32,
        flags: u32,
        cmd: u32,
        input: &[u8],
        out_size: u32,
        reply: ReplyIoctl,
    ) {
        if flags != 0 || (!matches!(cmd, BEGIN_DESKTOP | BIND_DESKTOP | crate::mounted::tls::CARRIER)
            && (!input.is_empty() || out_size != 0))
        {
            reply.error(EINVAL);
            return;
        }
        let mut table = self.duplex.table.lock();
        let Some(entry) = table.get_mut(&fh).filter(|entry| entry.ino == ino) else {
            reply.error(EBADF);
            return;
        };
        if entry.uid != uid || Self::duplex_authorized(entry).is_err() {
            entry.endpoint.abort();
            reply.error(EACCES);
            return;
        }
        match cmd {
            crate::mounted::tls::CARRIER => {
                if input.is_empty() && out_size == 16 && entry.subscription.is_none()
                    && !entry.read_eof && !entry.write_shutdown
                    && entry.plugin == "browser_carrier" && entry.stream == "browser_tls"
                {
                    reply.ioctl(0, entry.descriptor.as_bytes());
                } else {
                    reply.error(EACCES);
                }
            }
            BEGIN_DESKTOP | BIND_DESKTOP => match self.desktop_ioctl(entry, cmd, input, out_size) {
                Ok(value) => reply.ioctl(0, value.as_bytes()),
                Err(error) => reply.error(error),
            },
            SHUT_WR_STREAM_IOCTL if !entry.write_shutdown => {
                match entry.endpoint.shutdown_write() {
                    Ok(()) => {
                        entry.write_shutdown = true;
                        reply.ioctl(0, &[]);
                    }
                    Err(error) => reply.error(io_errno(&error)),
                }
            }
            SHUT_WR_STREAM_IOCTL => reply.ioctl(0, &[]),
            ABORT_STREAM_IOCTL => {
                entry.endpoint.abort();
                reply.ioctl(0, &[]);
            }
            _ => reply.error(libc::ENOTTY),
        }
    }

    pub(super) fn duplex_poll(
        &self,
        ino: u64,
        fh: u64,
        uid: u32,
        handle: fuser::PollHandle,
        events: u32,
        flags: u32,
        reply: ReplyPoll,
    ) {
        if flags & !fuser::consts::FUSE_POLL_SCHEDULE_NOTIFY != 0 {
            reply.error(EINVAL);
            return;
        }
        let table = self.duplex.table.lock();
        let Some(entry) = table.get(&fh).filter(|entry| entry.ino == ino) else {
            reply.error(EBADF);
            return;
        };
        if entry.uid != uid || Self::duplex_authorized(entry).is_err() {
            entry.endpoint.abort();
            reply.poll(libc::POLLERR as u32);
            return;
        }
        let scheduled = (flags & fuser::consts::FUSE_POLL_SCHEDULE_NOTIFY != 0).then_some(handle);
        match entry.endpoint.poll(events, scheduled) {
            Ok(mut ready) => {
                if entry.read_eof {
                    ready |= libc::POLLHUP as u32;
                }
                reply.poll(ready);
            }
            Err(_) => reply.poll(libc::POLLERR as u32),
        }
    }

    pub(super) fn duplex_release(&self, ino: u64, fh: u64, reply: ReplyEmpty) {
        let Some(entry) = self.duplex.remove(ino, fh) else {
            reply.error(EBADF);
            return;
        };
        if !(entry.read_eof && entry.write_shutdown) {
            entry.endpoint.abort();
        }
        reply.ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_binding_requires_both_original_descriptions_and_expires() {
        let now = Instant::now();
        let mut a = Pairing::Unused;
        let mut b = Pairing::Unused;
        let challenge = a.begin(now).unwrap();
        let other = b.begin(now).unwrap();
        assert!(a.begin(now).is_err());
        assert!(b.pair(challenge, 5, now).is_err());
        let reply = a.pair(challenge, 5, now).unwrap();
        assert!(a.pair(challenge, 6, now).is_err());
        assert!(b.finish(reply, now).is_err());
        assert_eq!(a.finish(reply, now).unwrap().0, 5);
        assert!(a.finish(reply, now).is_err());
        let late = b.pair(other, 7, now).unwrap();
        assert!(b.finish(late, now + Duration::from_secs(5)).is_err());
    }
}

