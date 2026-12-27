//! The desktop's stateless mount of its identity container (design §3, "The
//! desktop's mount of its identity"). Nothing here is authoritative. The view
//! is replicated from the identity and checked by content hash, and every
//! call, grant check, progress read and publication selection crosses one
//! gRPC connection to the identity's door, where it runs as that container
//! and lands on its ledger. The identity is proven once per TLS connection
//! with a perspective-key proof bound to that connection's exporter; a new
//! connection proves again before it carries anything.

use crate::transport::{DOOR_NAME, EXPORTER_BYTES, UPGRADE_TIMEOUT};
use crate::wire::{self, Channel, Keys, Kind, Subprotocol};
use _3tched_fs::dispatch::CallError;
use _3tched_fs::fuse_fs::LocalExecutor;
use _3tched_fs::model::MethodDecl;
use _3tched_fs::namespace::Surface;
use _3tched_fs::publication::{Pending, Readiness, Request, Source};
use _3tched_fs::store::{ObjectStore, ViewManifest};
use anyhow::{Context, Result, anyhow, ensure};
use hyper_util::rt::TokioIo;
use proto::publication_reply::Reply;
use proto::remote_mount_client::RemoteMountClient;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use tonic::transport::{Channel as GrpcChannel, Endpoint};
use tonic::{Code, Status};

pub mod desktop;

pub mod proto {
    tonic::include_proto!("threetched.mount.v1");
}

/// RFC 5705 label both ends use for the mount connection's exporter.
pub const MOUNT_EXPORTER_LABEL: &[u8] = b"EXPORTER-3tched-mount-v1";
pub const CHALLENGE_BYTES: usize = 32;
/// Largest view the identity may send: its body and every object it names.
pub const MAX_VIEW_BYTES: usize = 64 * 1024 * 1024;
/// Largest progress document one running operation may publish.
pub const MAX_PROGRESS_BYTES: usize = 1024 * 1024;
/// Keeps the connection, and the tunnel under it, open while the mount idles.
pub const KEEPALIVE: Duration = Duration::from_secs(15);

/// The mount's client configuration: the provider's trust anchors and door
/// name, with HTTP/2 the only protocol offered.
pub fn client_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let mut config = (*crate::transport::client_config(roots)).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

pub fn surface_code(surface: Surface) -> proto::Surface {
    match surface {
        Surface::Our => proto::Surface::Our,
        Surface::Binary => proto::Surface::Binary,
    }
}

pub fn surface_of(code: i32) -> Option<Surface> {
    match proto::Surface::try_from(code).ok()? {
        proto::Surface::Our => Some(Surface::Our),
        proto::Surface::Binary => Some(Surface::Binary),
        proto::Surface::Unspecified => None,
    }
}

/// One call's result as it crosses the connection. The door encodes its own
/// executor's answer with this; the mount decodes it with [`outcome_result`].
pub fn outcome(result: Result<Value, CallError>) -> proto::Outcome {
    use proto::FailureKind as F;
    let failure = |kind: F, message: String| {
        proto::outcome::Answer::Failure(proto::Failure { kind: kind as i32, message })
    };
    let answer = match result {
        Ok(value) => match serde_json::to_vec(&value) {
            Ok(bytes) => proto::outcome::Answer::Value(bytes),
            Err(error) => failure(F::Executor, format!("result is not encodable: {error}")),
        },
        Err(error) => match error {
            CallError::Json(message) => failure(F::Json, message),
            CallError::Arguments(message) => failure(F::Arguments, message),
            CallError::Registration(message) => failure(F::Registration, message),
            CallError::Refused(message) => failure(F::Refused, message),
            CallError::Unsupported(message) => failure(F::Unsupported, message),
            CallError::Transport(message) => failure(F::Transport, message),
            CallError::Executor(message) => failure(F::Executor, message),
            CallError::OutcomeUnknown(message) => failure(F::OutcomeUnknown, message),
            CallError::Contract(message) => failure(F::Contract, message),
        },
    };
    proto::Outcome { answer: Some(answer) }
}

pub fn outcome_result(outcome: proto::Outcome) -> Result<Value, CallError> {
    use proto::FailureKind as F;
    match outcome.answer {
        Some(proto::outcome::Answer::Value(bytes)) => serde_json::from_slice(&bytes)
            .map_err(|error| CallError::Transport(format!("the identity returned an unreadable result: {error}"))),
        Some(proto::outcome::Answer::Failure(failure)) => {
            let message = failure.message;
            Err(match F::try_from(failure.kind).unwrap_or(F::Unspecified) {
                F::Json => CallError::Json(message),
                F::Arguments => CallError::Arguments(message),
                F::Registration => CallError::Registration(message),
                F::Refused => CallError::Refused(message),
                F::Unsupported => CallError::Unsupported(message),
                F::Transport => CallError::Transport(message),
                F::Executor => CallError::Executor(message),
                F::OutcomeUnknown => CallError::OutcomeUnknown(message),
                F::Contract => CallError::Contract(message),
                F::Unspecified => CallError::Transport(format!("the identity sent an unknown failure: {message}")),
            })
        }
        None => Err(CallError::Transport("the identity returned no outcome".into())),
    }
}

/// The exporter of one door-side TLS connection, given to every request on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Exporter(pub [u8; EXPORTER_BYTES]);

/// The connection currently open to the door; the generation changes each
/// time a new connection replaces it.
#[derive(Default)]
struct Link {
    generation: u64,
    exporter: Option<[u8; EXPORTER_BYTES]>,
}

#[derive(Clone)]
struct Dialer {
    door: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    link: Arc<Mutex<Link>>,
}

impl Dialer {
    async fn dial(self) -> io::Result<TokioIo<TlsStream<TcpStream>>> {
        let tcp = TcpStream::connect(self.door).await?;
        tcp.set_nodelay(true)?;
        let name = rustls::pki_types::ServerName::try_from(DOOR_NAME).map_err(io::Error::other)?;
        let tls = TlsConnector::from(self.config.clone()).connect(name, tcp).await?;
        let session = tls.get_ref().1;
        if session.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err(io::Error::other("the door did not select h2"));
        }
        let mut exporter = [0; EXPORTER_BYTES];
        session.export_keying_material(&mut exporter, MOUNT_EXPORTER_LABEL, None).map_err(io::Error::other)?;
        let mut link = self.link.lock().map_err(|_| io::Error::other("the mount's connection state is poisoned"))?;
        link.generation += 1;
        link.exporter = Some(exporter);
        drop(link);
        Ok(TokioIo::new(tls))
    }
}

impl tower_service::Service<tonic::codegen::http::Uri> for Dialer {
    type Response = TokioIo<TlsStream<TcpStream>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: tonic::codegen::http::Uri) -> Self::Future {
        let dialer = self.clone();
        Box::pin(async move {
            tokio::time::timeout(UPGRADE_TIMEOUT, dialer.dial())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the door did not accept the mount connection in time"))?
        })
    }
}

type Client = RemoteMountClient<GrpcChannel>;

/// The proof that covers the open connection, counted so that requests
/// refused at the same time prove again once, not once each.
#[derive(Clone, Copy)]
struct Attached {
    generation: u64,
    proof: u64,
}

/// The views the mount projects. The door pins a view per connection, so a
/// new connection, or a view the identity replaced, is replicated again.
#[derive(Default)]
struct Pins {
    /// Bumped each time the views are pinned again, so requests refused at
    /// the same time replicate once, not once each.
    round: u64,
    views: HashMap<i32, (ObjectStore, String)>,
}

/// One proven connection to the identity's door, shared by both surfaces.
pub struct Remote {
    client: Client,
    link: Arc<Mutex<Link>>,
    keys: Keys,
    attached: tokio::sync::Mutex<Option<Attached>>,
    pins: tokio::sync::Mutex<Pins>,
    /// Signalled when the identity's view of a projected surface is no
    /// longer the one mounted; the mount then remounts the new view.
    changed: tokio::sync::Notify,
    runtime: tokio::runtime::Handle,
}

impl Remote {
    /// Connects to the door, attaches, and keeps the connection on the
    /// current runtime.
    pub async fn connect(door: SocketAddr, config: Arc<rustls::ClientConfig>, keys: Keys) -> Result<Arc<Self>> {
        let link = Arc::new(Mutex::new(Link::default()));
        let dialer = Dialer { door, config, link: link.clone() };
        // The dialer is the TLS layer; tonic adds none of its own.
        let channel = Endpoint::from_shared(format!("http://{DOOR_NAME}"))?
            .http2_keep_alive_interval(KEEPALIVE)
            .keep_alive_while_idle(true)
            .connect_with_connector(dialer)
            .await
            .context("the door refused the mount connection")?;
        let client = RemoteMountClient::new(channel)
            .max_decoding_message_size(MAX_VIEW_BYTES)
            .max_encoding_message_size(MAX_VIEW_BYTES);
        let remote = Arc::new(Self {
            client,
            link,
            keys,
            attached: tokio::sync::Mutex::new(None),
            pins: tokio::sync::Mutex::new(Pins::default()),
            changed: tokio::sync::Notify::new(),
            runtime: tokio::runtime::Handle::current(),
        });
        remote.attach(None).await?;
        Ok(remote)
    }

    fn current_link(&self) -> Result<(u64, [u8; EXPORTER_BYTES])> {
        let link = self.link.lock().map_err(|_| anyhow!("the mount's connection state is poisoned"))?;
        Ok((link.generation, link.exporter.context("no connection to the door is open")?))
    }

    /// Proves the identity on the connection that is open now, unless the
    /// proof that covers it is not the one the door refused (`stale`).
    async fn attach(&self, stale: Option<u64>) -> Result<u64> {
        let mut attached = self.attached.lock().await;
        if let Some(current) = *attached
            && current.generation == self.current_link()?.0
            && Some(current.proof) != stale
        {
            return Ok(current.proof);
        }
        let mut client = self.client.clone();
        let challenge = client
            .challenge(proto::ChallengeRequest {})
            .await
            .map_err(|status| anyhow!("the door refused a mount challenge: {}", status.message()))?
            .into_inner()
            .record;
        let (generation, exporter) = self.current_link()?;
        let mut channel = Channel::provider(Subprotocol::Mount, self.keys.clone());
        let record = channel.receive(&challenge).context("the door's challenge did not verify under the bridge key")?;
        let nonce = record.body.get("challenge").and_then(Value::as_str).context("the challenge carries no nonce")?;
        ensure!(wire::parse_bytes(nonce)?.len() == CHALLENGE_BYTES, "the challenge nonce has the wrong length");
        ensure!(
            record.body.get("role").and_then(Value::as_str) == Some(Subprotocol::Mount.provider().name()),
            "the challenge is for another role"
        );
        let mut body = Map::new();
        body.insert("challenge".into(), Value::String(nonce.to_owned()));
        body.insert("exporter".into(), Value::String(wire::encode_bytes(&exporter)));
        // The bridge's own bindings for this connection, answered as given.
        for field in ["role", "route_generation", "session_epoch"] {
            let value = record.body.get(field).cloned().with_context(|| format!("the challenge names no {field}"))?;
            body.insert(field.into(), value);
        }
        let proof = channel.send(Kind::Proof, body)?;
        let reply = client
            .attach(proto::WireRecord { record: proof })
            .await
            .map_err(|status| anyhow!("the identity did not accept the mount proof: {}", status.message()))?
            .into_inner()
            .record;
        let record = channel.receive(&reply).context("the attachment did not verify under the bridge key")?;
        ensure!(
            record.kind == Kind::Attached
                && record.body.get("exporter").and_then(Value::as_str) == Some(wire::encode_bytes(&exporter).as_str()),
            "the attachment names another connection"
        );
        ensure!(self.current_link()?.0 == generation, "the connection to the door changed during attachment");
        let proof = attached.map_or(1, |current| current.proof + 1);
        *attached = Some(Attached { generation, proof });
        Ok(proof)
    }

    /// One request on a proven connection. A connection the door has not seen
    /// attach answers UNAUTHENTICATED before doing anything, so that request
    /// is repeated once after attaching again.
    async fn attached<T, F, Fut>(&self, request: &F) -> Result<T, Status>
    where
        F: Fn(Client) -> Fut,
        Fut: Future<Output = Result<tonic::Response<T>, Status>>,
    {
        let unproven = |error: anyhow::Error| Status::unauthenticated(format!("{error:#}"));
        let proof = self.attach(None).await.map_err(unproven)?;
        match request(self.client.clone()).await {
            Err(status) if status.code() == Code::Unauthenticated => {
                self.attach(Some(proof)).await.map_err(unproven)?;
                request(self.client.clone()).await
            }
            other => other,
        }
        .map(tonic::Response::into_inner)
    }

    /// One request on a proven connection with the mounted views pinned. A
    /// method reference the door cannot match to this connection's views
    /// answers ABORTED before any effect: the views are replicated on this
    /// connection again, and the request is repeated once if none of them
    /// changed. A changed view is left to the mount to remount.
    async fn invoke<T, F, Fut>(&self, request: F) -> Result<T, Status>
    where
        F: Fn(Client) -> Fut,
        Fut: Future<Output = Result<tonic::Response<T>, Status>>,
    {
        let round = self.pins.lock().await.round;
        match self.attached(&request).await {
            Err(status) if status.code() == Code::Aborted => {
                if self.repin(round).await.map_err(|error| Status::aborted(format!("{error:#}")))? {
                    self.attached(&request).await
                } else {
                    Err(status)
                }
            }
            other => other,
        }
    }

    /// Replicates every mounted surface on the open connection again, unless
    /// another request already did since `round`. True when every view is
    /// still the one mounted.
    async fn repin(&self, round: u64) -> Result<bool> {
        let mut pins = self.pins.lock().await;
        if pins.round == round {
            let views: Vec<(i32, ObjectStore, String)> =
                pins.views.iter().map(|(code, (store, id))| (*code, store.clone(), id.clone())).collect();
            for (code, store, mounted) in views {
                let view = self.fetch(code, &store).await?;
                if view.view_id != mounted {
                    tracing::info!(surface = code, "the identity's view changed; remounting");
                    self.changed.notify_one();
                    return Ok(false);
                }
            }
            pins.round += 1;
        }
        Ok(true)
    }

    /// Waits until the identity's view of a mounted surface is replaced. A
    /// change seen before the wait began is not lost.
    pub async fn view_changed(&self) {
        self.changed.notified().await;
    }

    /// The same request, run on the connection's own runtime so it can be
    /// awaited or waited on from any thread.
    fn run<T, F, Fut>(self: &Arc<Self>, request: F) -> tokio::task::JoinHandle<Result<T, Status>>
    where
        T: Send + 'static,
        F: Fn(Client) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<tonic::Response<T>, Status>> + Send + 'static,
    {
        let remote = self.clone();
        self.runtime.spawn(async move { remote.invoke(request).await })
    }

    /// Copies the identity's current view of `surface` into `store`, checking
    /// every object and the view body against their content hashes. The
    /// store's current pointer is not moved; the mount pins the returned view.
    pub async fn replicate(&self, surface: Surface, store: &ObjectStore) -> Result<ViewManifest> {
        let code = surface_code(surface) as i32;
        let view = self.fetch(code, store).await?;
        let mut pins = self.pins.lock().await;
        pins.views.insert(code, (store.clone(), view.view_id.clone()));
        pins.round += 1;
        Ok(view)
    }

    /// One GetView on the open connection, imported and checked; this pins
    /// that view for the connection at the door.
    async fn fetch(&self, code: i32, store: &ObjectStore) -> Result<ViewManifest> {
        let bundle = self
            .attached(&|mut client: Client| async move { client.get_view(proto::ViewRequest { surface: code }).await })
            .await
            .map_err(|status| anyhow!("the identity did not send its view: {}", status.message()))?;
        let mut total = bundle.view_body.len();
        for (hash, bytes) in &bundle.objects {
            total = total.saturating_add(bytes.len());
            ensure!(total <= MAX_VIEW_BYTES, "the identity's view exceeds {MAX_VIEW_BYTES} bytes");
            store.import_object_bytes(hash, bytes).with_context(|| format!("object {hash} from the identity"))?;
        }
        let view = store
            .import_view_body(&bundle.view_id, &bundle.view_body)
            .context("the identity's view body")?;
        ensure!(
            bundle.objects.keys().all(|hash| view.objects.values().any(|named| named == hash))
                && view.objects.values().all(|hash| bundle.objects.contains_key(hash)),
            "the identity sent objects its view does not name, or left one out"
        );
        Ok(view)
    }

    /// The executor one surface's mount calls through.
    pub fn executor(self: &Arc<Self>, surface: Surface, view: &ViewManifest) -> Arc<RemoteExecutor> {
        Arc::new(RemoteExecutor {
            remote: self.clone(),
            surface: surface_code(surface),
            view_id: view.view_id.clone(),
            progress: Arc::new(Mutex::new(HashMap::new())),
        })
    }
}

/// The mount's executor: each operation runs as the identity container on
/// the far side of the door. Duplex streams and prepared descriptors stay
/// with the identity's own mount and keep the trait's refusals. A call runs to
/// completion on the identity: it cannot be cancelled from the desktop.
pub struct RemoteExecutor {
    remote: Arc<Remote>,
    surface: proto::Surface,
    view_id: String,
    progress: Arc<Mutex<HashMap<uuid::Uuid, Vec<u8>>>>,
}

impl RemoteExecutor {
    fn method(&self, plugin_id: &str, method: &str) -> proto::MethodRef {
        proto::MethodRef {
            surface: self.surface as i32,
            view_id: self.view_id.clone(),
            plugin_id: plugin_id.to_owned(),
            method: method.to_owned(),
        }
    }

    fn operation(&self, operation: uuid::Uuid) -> proto::OperationRef {
        proto::OperationRef { surface: self.surface as i32, operation_id: operation.to_string() }
    }

    /// Copies what the operation publishes into the buffer `progress` reads.
    fn watch(&self, operation: uuid::Uuid) -> tokio::task::JoinHandle<()> {
        let remote = self.remote.clone();
        let progress = self.progress.clone();
        let request = self.operation(operation);
        self.remote.runtime.spawn(async move {
            let stream = remote
                .invoke(|mut client| {
                    let request = request.clone();
                    async move { client.watch_progress(request).await }
                })
                .await;
            let mut stream = match stream {
                Ok(stream) => stream,
                Err(status) => {
                    tracing::debug!(%operation, "no progress from the identity: {}", status.message());
                    return;
                }
            };
            loop {
                match stream.message().await {
                    Ok(Some(chunk)) if chunk.document.len() <= MAX_PROGRESS_BYTES => {
                        if let Ok(mut progress) = progress.lock() {
                            progress.insert(operation, chunk.document);
                        }
                    }
                    Ok(Some(_)) => {
                        tracing::debug!(%operation, "progress document over {MAX_PROGRESS_BYTES} bytes");
                        return;
                    }
                    Ok(None) => return,
                    Err(status) => {
                        tracing::debug!(%operation, "progress ended: {}", status.message());
                        return;
                    }
                }
            }
        })
    }
}

impl LocalExecutor for RemoteExecutor {
    fn publication<'a>(&'a self, catalog: &'a str, generation: u64) -> Pending<'a, Box<dyn Source>> {
        let open = proto::PublicationOpen { surface: self.surface as i32, catalog: catalog.to_owned(), generation };
        let remote = self.remote.clone();
        Box::pin(async move {
            let task = remote.run(move |mut client| {
                let open = open.clone();
                async move { client.open_publication(open).await }
            });
            match reply(task.await)? {
                Reply::Handle(handle) => Ok(Box::new(RemoteSource { remote, handle }) as Box<dyn Source>),
                _ => Err(libc::EPROTO),
            }
        })
    }

    fn authorize(&self, plugin: &str, method: &str, _declaration: &MethodDecl) -> Result<(), CallError> {
        let request = self.method(plugin, method);
        let task = self.remote.run(move |mut client| {
            let request = request.clone();
            async move { client.authorize(request).await }
        });
        match futures::executor::block_on(task) {
            Ok(Ok(outcome)) => outcome_result(outcome).map(drop),
            Ok(Err(status)) => Err(CallError::Refused(format!("the identity could not check this grant: {}", status.message()))),
            Err(_) => Err(CallError::Refused("the mount's connection task stopped before the grant was checked".into())),
        }
    }

    fn call<'a>(
        &'a self,
        plugin_id: &'a str,
        method_name: &'a str,
        _method: &'a MethodDecl,
        arguments: Value,
        operation_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send + 'a>> {
        Box::pin(async move {
            let arguments = serde_json::to_vec(&arguments).map_err(|error| CallError::Json(error.to_string()))?;
            let request = proto::CallRequest {
                method: Some(self.method(plugin_id, method_name)),
                arguments,
                operation_id: operation_id.to_owned(),
            };
            let operation = uuid::Uuid::parse_str(operation_id).ok();
            let watch = operation.map(|operation| self.watch(operation));
            let task = self.remote.run(move |mut client| {
                let request = request.clone();
                async move { client.call(request).await }
            });
            let result = task.await;
            if let Some(watch) = watch {
                watch.abort();
            }
            if let (Some(operation), Ok(mut progress)) = (operation, self.progress.lock()) {
                progress.remove(&operation);
            }
            match result {
                Ok(Ok(outcome)) => outcome_result(outcome),
                Ok(Err(status)) if status.code() == Code::Unauthenticated => Err(CallError::Refused(format!(
                    "the identity did not accept this connection: {}",
                    status.message()
                ))),
                // Refused before any effect: the mount is being refreshed.
                Ok(Err(status)) if status.code() == Code::Aborted => Err(CallError::Refused(format!(
                    "the identity's view changed; the mount is remounting it: {}",
                    status.message()
                ))),
                Ok(Err(status)) => Err(CallError::OutcomeUnknown(format!(
                    "operation_id={operation_id}; the connection to the identity failed: {}",
                    status.message()
                ))),
                Err(_) => Err(CallError::OutcomeUnknown(format!(
                    "operation_id={operation_id}; the mount's connection task stopped"
                ))),
            }
        })
    }

    fn progress(&self, operation_id: uuid::Uuid) -> Option<Vec<u8>> {
        self.progress.lock().ok()?.get(&operation_id).cloned()
    }

}

fn reply(result: Result<Result<proto::PublicationReply, Status>, tokio::task::JoinError>) -> Result<Reply, i32> {
    match result {
        Ok(Ok(proto::PublicationReply { reply: Some(Reply::Errno(errno)) })) => Err(if errno > 0 { errno } else { libc::EIO }),
        Ok(Ok(proto::PublicationReply { reply: Some(reply) })) => Ok(reply),
        Ok(Ok(proto::PublicationReply { reply: None })) => Err(libc::EPROTO),
        Ok(Err(status)) if status.code() == Code::Unauthenticated => Err(libc::EACCES),
        _ => Err(libc::EIO),
    }
}

/// One publication session the identity keeps for this mount.
struct RemoteSource {
    remote: Arc<Remote>,
    handle: String,
}

impl Source for RemoteSource {
    fn query(&mut self, req: Request, schema_pin: Option<String>) -> Pending<'_, Vec<u8>> {
        let query = serde_json::to_vec(&req)
            .map(|request| proto::PublicationQuery { handle: self.handle.clone(), request, schema_pin });
        let remote = self.remote.clone();
        Box::pin(async move {
            let query = query.map_err(|_| libc::EINVAL)?;
            let task = remote.run(move |mut client| {
                let query = query.clone();
                async move { client.query_publication(query).await }
            });
            match reply(task.await)? {
                Reply::Document(document) => Ok(document),
                _ => Err(libc::EPROTO),
            }
        })
    }

    fn readiness(&self) -> Result<Arc<dyn Readiness>, i32> {
        Ok(Arc::new(RemoteReadiness { remote: self.remote.clone(), handle: self.handle.clone() }))
    }
}

impl Drop for RemoteSource {
    fn drop(&mut self) {
        let handle = proto::PublicationHandle { handle: self.handle.clone() };
        drop(self.remote.run(move |mut client| {
            let handle = handle.clone();
            async move { client.close_publication(handle).await }
        }));
    }
}

struct RemoteReadiness {
    remote: Arc<Remote>,
    handle: String,
}

impl Readiness for RemoteReadiness {
    fn wait(&self) -> Pending<'_, bool> {
        let handle = proto::PublicationHandle { handle: self.handle.clone() };
        let task = self.remote.run(move |mut client| {
            let handle = handle.clone();
            async move { client.wait_publication(handle).await }
        });
        Box::pin(async move {
            match reply(task.await)? {
                Reply::Ready(ready) => Ok(ready),
                _ => Err(libc::EPROTO),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Signer;
    use _3tched_fs::model::{PluginSchema, TypedObjectBlob};
    use _3tched_fs::namespace::ProjectionTarget;
    use _3tched_fs::source::SourceSnapshot;
    use ed25519_dalek::SigningKey;
    use futures::StreamExt;
    use proto::remote_mount_server::{RemoteMount, RemoteMountServer};
    use serde_json::json;
    use sha2::Digest;
    use std::collections::{BTreeMap, HashSet};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use std::task::Poll;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::TcpListener;
    use tonic::{Request as GrpcRequest, Response};

    /// The bridge's side of the handshake as the door relays it: its signed
    /// challenge with the bindings it chose, and the proof checked against
    /// them and this connection's own exporter.
    struct Attachment {
        channel: Channel,
        challenge: [u8; CHALLENGE_BYTES],
    }

    const BINDINGS: [(&str, &str); 3] = [("role", "mount"), ("route_generation", "3"), ("session_epoch", "epoch")];

    impl Attachment {
        fn challenge(keys: Keys, epoch: u64, challenge: [u8; CHALLENGE_BYTES]) -> Result<(Self, Vec<u8>)> {
            let mut channel = Channel::bridge(Subprotocol::Mount, keys);
            let mut body = Map::new();
            body.insert("connection_epoch".into(), Value::String(epoch.to_string()));
            body.insert("challenge".into(), Value::String(wire::encode_bytes(&challenge)));
            for (field, value) in BINDINGS {
                body.insert(field.into(), Value::String(value.into()));
            }
            let record = channel.send(Kind::Challenge, body)?;
            Ok((Self { channel, challenge }, record))
        }

        fn accept(mut self, proof: &[u8], exporter: &[u8; EXPORTER_BYTES]) -> Result<Vec<u8>> {
            let record = self.channel.receive(proof).context("the mount proof did not verify")?;
            ensure!(record.kind == Kind::Proof, "not a proof");
            let exporter = wire::encode_bytes(exporter);
            let mut expected = vec![("challenge", wire::encode_bytes(&self.challenge)), ("exporter", exporter.clone())];
            expected.extend(BINDINGS.map(|(field, value)| (field, value.to_owned())));
            ensure!(
                record.body.len() == expected.len()
                    && expected.iter().all(|(field, value)| record.body.get(*field).and_then(Value::as_str) == Some(value.as_str())),
                "the mount proof is bound to another challenge, connection or binding"
            );
            let mut attached = Map::new();
            attached.insert("exporter".into(), Value::String(exporter));
            Ok(self.channel.send(Kind::Attached, attached)?)
        }
    }

/// One accepted door-side TLS connection that carries its own exporter.
struct ExportedTls<S> {
    io: tokio_rustls::server::TlsStream<S>,
    exporter: Exporter,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ExportedTls<S> {
    fn new(io: tokio_rustls::server::TlsStream<S>) -> Result<Self> {
        let session = io.get_ref().1;
        ensure!(session.alpn_protocol() == Some(b"h2".as_slice()), "the mount did not select h2");
        let mut exporter = [0; EXPORTER_BYTES];
        session.export_keying_material(&mut exporter, MOUNT_EXPORTER_LABEL, None)?;
        Ok(Self { io, exporter: Exporter(exporter) })
    }
}

impl<S: Send + Sync + 'static> tonic::transport::server::Connected for ExportedTls<S> {
    type ConnectInfo = Exporter;
    fn connect_info(&self) -> Exporter {
        self.exporter
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ExportedTls<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ExportedTls<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}


    fn schema() -> PluginSchema {
        _3tched_fs::model::from_sealed(
            serde_json::from_value(json!({
                "name":"demo", "version":"1", "description":"fixture",
                "fields": {"shown":{"field_type":"boolean","required":true}},
                "public_state":{"paths":["/shown"]},
                "methods":{"read":{"name":"read","args":{"type":"object"},"side_effect":"read","idempotent":true,"subid":"obs.demo.read@v1"}}
            }))
            .unwrap(),
        )
        .unwrap()
    }

    fn identity_store(directory: &Path) -> (ObjectStore, ViewManifest) {
        let store = ObjectStore::open(directory).unwrap();
        let schema = schema();
        let hash = format!("{:x}", sha2::Sha256::digest(serde_json::to_vec(&schema).unwrap()));
        let object = TypedObjectBlob::new_public("demo".into(), hash, schema, json!({"shown": true})).unwrap();
        let snapshot = SourceSnapshot {
            catalog_hash: "fixture".into(),
            catalog_generation: 1,
            objects: BTreeMap::from([("demo".to_string(), object)]),
        };
        let view = store.capture_snapshot(snapshot, true).unwrap();
        (store, view)
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn internal(error: anyhow::Error) -> Status {
        Status::internal(format!("{error:#}"))
    }

    fn exporter_of<T>(request: &GrpcRequest<T>) -> Result<Exporter, Status> {
        request.extensions().get::<Exporter>().copied().ok_or_else(|| Status::internal("no exporter"))
    }

    /// The identity's side, as the door serves it: this fixture answers
    /// from its own store and records what reached it.
    struct Door {
        store: ObjectStore,
        keys: Keys,
        pending: Mutex<HashMap<Exporter, Attachment>>,
        attached: Mutex<HashSet<Exporter>>,
        attaches: AtomicUsize,
        tamper: AtomicBool,
    }

    impl Door {
        fn new(store: ObjectStore, keys: Keys) -> Arc<Self> {
            Arc::new(Self {
                store,
                keys,
                pending: Mutex::new(HashMap::new()),
                attached: Mutex::new(HashSet::new()),
                attaches: AtomicUsize::new(0),
                tamper: AtomicBool::new(false),
            })
        }

        fn admit<T>(&self, request: &GrpcRequest<T>) -> Result<(), Status> {
            let exporter = exporter_of(request)?;
            if self.attached.lock().unwrap().contains(&exporter) {
                Ok(())
            } else {
                Err(Status::unauthenticated("this connection has not attached"))
            }
        }
    }

    struct Served(Arc<Door>);
    type Progress = Pin<Box<dyn futures::Stream<Item = Result<proto::ProgressChunk, Status>> + Send>>;

    fn publication(reply: Reply) -> Result<Response<proto::PublicationReply>, Status> {
        Ok(Response::new(proto::PublicationReply { reply: Some(reply) }))
    }

    #[async_trait::async_trait]
    impl RemoteMount for Served {
        type DesktopStream = Pin<Box<dyn futures::Stream<Item = Result<proto::WireRecord, Status>> + Send>>;

        async fn desktop(
            &self,
            request: GrpcRequest<tonic::Streaming<proto::WireRecord>>,
        ) -> Result<Response<Self::DesktopStream>, Status> {
            self.0.admit(&request)?;
            // This fixture exposes only demo.read, never a desktop admission.
            Err(Status::permission_denied("no desktop in the mounted view"))
        }

        async fn challenge(&self, request: GrpcRequest<proto::ChallengeRequest>) -> Result<Response<proto::WireRecord>, Status> {
            let exporter = exporter_of(&request)?;
            let (attachment, record) =
                Attachment::challenge(self.0.keys.clone(), 7, [3; CHALLENGE_BYTES]).map_err(internal)?;
            self.0.pending.lock().unwrap().insert(exporter, attachment);
            Ok(Response::new(proto::WireRecord { record }))
        }

        async fn attach(&self, request: GrpcRequest<proto::WireRecord>) -> Result<Response<proto::WireRecord>, Status> {
            let exporter = exporter_of(&request)?;
            let attachment = self
                .0
                .pending
                .lock()
                .unwrap()
                .remove(&exporter)
                .ok_or_else(|| Status::failed_precondition("no challenge on this connection"))?;
            let record = attachment
                .accept(&request.get_ref().record, &exporter.0)
                .map_err(|error| Status::permission_denied(format!("{error:#}")))?;
            self.0.attached.lock().unwrap().insert(exporter);
            self.0.attaches.fetch_add(1, SeqCst);
            Ok(Response::new(proto::WireRecord { record }))
        }

        async fn get_view(&self, request: GrpcRequest<proto::ViewRequest>) -> Result<Response<proto::ViewBundle>, Status> {
            self.0.admit(&request)?;
            let store = &self.0.store;
            let id = store.current_view_id().map_err(internal)?.ok_or_else(|| Status::not_found("no view"))?;
            let view = store.read_view(&id).map_err(internal)?;
            let mut objects = HashMap::new();
            for hash in view.objects.values() {
                let mut bytes = store.object_bytes(hash).map_err(internal)?;
                if self.0.tamper.load(SeqCst) {
                    let last = bytes.len() - 2;
                    bytes[last] ^= 1;
                }
                objects.insert(hash.clone(), bytes);
            }
            let view_body = store.view_body_bytes(&id).map_err(internal)?;
            Ok(Response::new(proto::ViewBundle { view_id: id, view_body, objects }))
        }

        async fn authorize(&self, request: GrpcRequest<proto::MethodRef>) -> Result<Response<proto::Outcome>, Status> {
            self.0.admit(&request)?;
            let method = request.into_inner();
            Ok(Response::new(outcome(if method.method == "read" {
                Ok(Value::Null)
            } else {
                Err(CallError::Refused("no grant for this method".into()))
            })))
        }

        async fn call(&self, request: GrpcRequest<proto::CallRequest>) -> Result<Response<proto::Outcome>, Status> {
            self.0.admit(&request)?;
            let call = request.into_inner();
            let method = call.method.unwrap_or_default();
            let arguments: Value =
                serde_json::from_slice(&call.arguments).map_err(|error| Status::invalid_argument(error.to_string()))?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(Response::new(outcome(Ok(json!({
                "plugin": method.plugin_id,
                "method": method.method,
                "view": method.view_id,
                "surface": method.surface,
                "arguments": arguments,
                "operation_id": call.operation_id,
            })))))
        }

        type WatchProgressStream = Progress;

        async fn watch_progress(&self, request: GrpcRequest<proto::OperationRef>) -> Result<Response<Progress>, Status> {
            self.0.admit(&request)?;
            let chunk = proto::ProgressChunk { document: br#"{"tokens":"hel"}"#.to_vec() };
            let stream = futures::stream::iter([Ok(chunk)]).chain(futures::stream::pending());
            Ok(Response::new(Box::pin(stream) as Progress))
        }

        async fn open_publication(
            &self,
            request: GrpcRequest<proto::PublicationOpen>,
        ) -> Result<Response<proto::PublicationReply>, Status> {
            self.0.admit(&request)?;
            let open = request.into_inner();
            publication(if open.catalog == "fixture" && open.generation == 1 {
                Reply::Handle("p1".into())
            } else {
                Reply::Errno(libc::ESTALE)
            })
        }

        async fn query_publication(
            &self,
            request: GrpcRequest<proto::PublicationQuery>,
        ) -> Result<Response<proto::PublicationReply>, Status> {
            self.0.admit(&request)?;
            let query = request.into_inner();
            let selection: Request =
                serde_json::from_slice(&query.request).map_err(|error| Status::invalid_argument(error.to_string()))?;
            publication(match (query.handle.as_str(), selection) {
                ("p1", Request::Catalog) => Reply::Document(br#"{"demo":"pin"}"#.to_vec()),
                _ => Reply::Errno(libc::ENOENT),
            })
        }

        async fn wait_publication(
            &self,
            request: GrpcRequest<proto::PublicationHandle>,
        ) -> Result<Response<proto::PublicationReply>, Status> {
            self.0.admit(&request)?;
            publication(Reply::Ready(request.get_ref().handle == "p1"))
        }

        async fn close_publication(
            &self,
            request: GrpcRequest<proto::PublicationHandle>,
        ) -> Result<Response<proto::PublicationReply>, Status> {
            self.0.admit(&request)?;
            publication(Reply::Closed(true))
        }
    }

    async fn serve(door: Arc<Door>) -> (SocketAddr, rustls::RootCertStore) {
        let certified = rcgen::generate_simple_self_signed(vec![DOOR_NAME.to_string()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certified.cert.der().clone()).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold((listener, acceptor), |(listener, acceptor)| async move {
            loop {
                let (tcp, _) = listener.accept().await.ok()?;
                if let Ok(tls) = acceptor.accept(tcp).await
                    && let Ok(connection) = ExportedTls::new(tls)
                {
                    return Some((Ok::<_, io::Error>(connection), (listener, acceptor)));
                }
            }
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(RemoteMountServer::new(Served(door)))
                .serve_with_incoming(Box::pin(incoming)),
        );
        (address, roots)
    }

    struct Fixture {
        _directory: tempfile::TempDir,
        door: Arc<Door>,
        view: ViewManifest,
        local: ObjectStore,
        address: SocketAddr,
        roots: rustls::RootCertStore,
    }

    async fn fixture() -> Fixture {
        let directory = tempfile::tempdir().unwrap();
        let (store, view) = identity_store(&directory.path().join("identity"));
        let door = Door::new(store, Keys::new(Signer::from_key(key(2)), key(1).verifying_key()));
        let (address, roots) = serve(door.clone()).await;
        let local = ObjectStore::open(directory.path().join("desktop")).unwrap();
        Fixture { _directory: directory, door, view, local, address, roots }
    }

    async fn connect(fixture: &Fixture, mount: SigningKey) -> Result<Arc<Remote>> {
        let keys = Keys::new(Signer::from_key(mount), key(2).verifying_key());
        Remote::connect(fixture.address, client_config(fixture.roots.clone()), keys).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_mount_replicates_the_view_and_runs_everything_as_the_identity() {
        let fixture = fixture().await;
        let remote = connect(&fixture, key(1)).await.unwrap();
        assert_eq!(fixture.door.attaches.load(SeqCst), 1);

        let view = remote.replicate(Surface::Our, &fixture.local).await.unwrap();
        assert_eq!(view.view_id, fixture.view.view_id);
        let object = &fixture.view.objects["demo"];
        assert_eq!(fixture.local.object_bytes(object).unwrap(), fixture.door.store.object_bytes(object).unwrap());
        assert_eq!(fixture.local.current_view_id().unwrap(), None, "the replica never moves its current pointer");

        let executor = remote.executor(Surface::Our, &view);
        let target = ProjectionTarget::View(view.view_id.clone());
        let declaration = _3tched_fs::dispatch::method_decl(&fixture.local, &target, "demo", "read").unwrap();
        let authorize = |method: &'static str| {
            let (executor, declaration) = (executor.clone(), declaration.clone());
            tokio::task::spawn_blocking(move || executor.authorize("demo", method, &declaration))
        };
        assert!(authorize("read").await.unwrap().is_ok());
        assert!(matches!(authorize("write").await.unwrap(), Err(CallError::Refused(_))));

        let operation = uuid::Uuid::new_v4();
        let running = {
            let (executor, declaration, id) = (executor.clone(), declaration.clone(), operation.to_string());
            tokio::spawn(async move { executor.call("demo", "read", &declaration, json!({"x": 1}), &id).await })
        };
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(executor.progress(operation).as_deref(), Some(br#"{"tokens":"hel"}"#.as_slice()));
        let result = running.await.unwrap().unwrap();
        assert_eq!(result["arguments"], json!({"x": 1}));
        assert_eq!(result["view"], json!(view.view_id));
        assert_eq!(result["surface"], json!(proto::Surface::Our as i32));
        assert_eq!(result["operation_id"], json!(operation.to_string()));
        assert!(executor.progress(operation).is_none(), "progress ends with the operation");

        assert!(matches!(executor.cancel(operation), Err(CallError::Unsupported(_))));

        let mut source = executor.publication("fixture", 1).await.unwrap();
        assert_eq!(source.query(Request::Catalog, None).await.unwrap(), br#"{"demo":"pin"}"#.to_vec());
        assert_eq!(source.query(Request::Binding, None).await.err(), Some(libc::ENOENT));
        assert!(source.readiness().unwrap().wait().await.unwrap());
        assert_eq!(executor.publication("fixture", 2).await.err(), Some(libc::ESTALE));
        assert_eq!(fixture.door.attaches.load(SeqCst), 1, "one proof covers the connection");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_the_door_no_longer_admits_proves_again_before_the_call() {
        let fixture = fixture().await;
        let remote = connect(&fixture, key(1)).await.unwrap();
        let view = remote.replicate(Surface::Binary, &fixture.local).await.unwrap();
        fixture.door.attached.lock().unwrap().clear();
        let executor = remote.executor(Surface::Binary, &view);
        let declaration = _3tched_fs::dispatch::method_decl(
            &fixture.local,
            &ProjectionTarget::View(view.view_id.clone()),
            "demo",
            "read",
        )
        .unwrap();
        let result = executor.call("demo", "read", &declaration, json!({}), &uuid::Uuid::new_v4().to_string()).await;
        assert_eq!(result.unwrap()["surface"], json!(proto::Surface::Binary as i32));
        assert_eq!(fixture.door.attaches.load(SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_proof_under_another_key_never_attaches() {
        let fixture = fixture().await;
        assert!(connect(&fixture, key(9)).await.is_err());
        assert_eq!(fixture.door.attaches.load(SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_view_that_fails_its_content_hash_is_not_kept() {
        let fixture = fixture().await;
        let remote = connect(&fixture, key(1)).await.unwrap();
        fixture.door.tamper.store(true, SeqCst);
        assert!(remote.replicate(Surface::Our, &fixture.local).await.is_err());
        assert!(fixture.local.read_view(&fixture.view.view_id).is_err());
    }

    #[test]
    fn the_attachment_is_bound_to_its_own_challenge_and_connection() {
        let bridge = || Keys::new(Signer::from_key(key(2)), key(1).verifying_key());
        let proof = |exporter: [u8; EXPORTER_BYTES]| {
            let (attachment, challenge) = Attachment::challenge(bridge(), 4, [5; CHALLENGE_BYTES]).unwrap();
            let mut mount = Channel::provider(Subprotocol::Mount, Keys::new(Signer::from_key(key(1)), key(2).verifying_key()));
            mount.receive(&challenge).unwrap();
            let mut body = Map::new();
            body.insert("challenge".into(), Value::String(wire::encode_bytes(&[5; CHALLENGE_BYTES])));
            body.insert("exporter".into(), Value::String(wire::encode_bytes(&exporter)));
            for (field, value) in BINDINGS {
                body.insert(field.into(), Value::String(value.into()));
            }
            let proof = mount.send(Kind::Proof, body).unwrap();
            (attachment, mount, proof)
        };
        let (attachment, _, record) = proof([1; EXPORTER_BYTES]);
        assert!(attachment.accept(&record, &[2; EXPORTER_BYTES]).is_err(), "another connection's exporter");
        let (attachment, mut mount, record) = proof([1; EXPORTER_BYTES]);
        let attached = attachment.accept(&record, &[1; EXPORTER_BYTES]).unwrap();
        assert_eq!(mount.receive(&attached).unwrap().kind, Kind::Attached);
        assert!(mount.send(Kind::Request, Map::new()).is_err(), "the mount subprotocol carries only its handshake");
        assert_eq!(Subprotocol::from_name("3tched.mount.v1"), None, "never negotiated on the provider socket");
    }
}
