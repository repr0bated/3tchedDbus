//! The identity door's side of the desktop's mount (design §3, "The
//! desktop's mount of its identity"). A mount connection attaches once,
//! through this carrier's own mounted `browser_carrier` steps: the bridge
//! signs the challenge, checks the proof under the identity's perspective key
//! and this connection's own exporter, and ledgers the attachment. Every later
//! request on the connection is carried on the door's own
//! `BindCurrentContainer` connection to the plugins bus, so it runs as this
//! container under its current grants and is written to its ledger. The door
//! decides nothing itself and keeps nothing past the connection.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use _3tched_fs::dispatch::{self, CallError, LiveProgress};
use _3tched_fs::fuse_fs::CallRoute;
use _3tched_fs::model::MethodDecl;
use _3tched_fs::mounted::{IdentityMode, MountedNamespace};
use _3tched_fs::namespace::Surface;
use _3tched_fs::publication::{Request as Selection, Source};
use op_linux_desktop::mount::{Exporter, outcome, proto, surface_of};
use op_linux_desktop::wire::{self, Subprotocol};
use proto::publication_reply::Reply;
use serde_json::{Value, json};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::desktop_native;
use super::provider_socket::{BEGIN, COMPLETE, mounted, text};
use crate::tls_door::MountedBrowser;

/// The plugins bus inside the container, as the container's own guest mount
/// reaches it.
const PLUGIN_BUS: &str = "unix:path=/run/opdbus/bus/plugins.sock";
/// The binary surface keeps its managed name across releases; exactly one of
/// these is mounted.
const NATIVE_MOUNT: &str = "/run/3tchedfs-native/3tchedFS";
const BINARY_MOUNTS: [&str; 2] = ["/run/mounts/threetched", "/run/mounts/threetchedFS"];
const PROGRESS_POLL: Duration = Duration::from_millis(60);
/// How long a progress reader waits for the operation it names to begin.
const PROGRESS_START: Duration = Duration::from_secs(5);
const SELF_PLUGIN: &str = "identity_sled";
const SELF_METHOD: &str = "get_own_identity";
const SELF_READ: &str = "cap.identity.sled.self.read@v1";
const SELF_WINDOW: Duration = Duration::from_secs(5);

pub(crate) use proto::remote_mount_server::RemoteMountServer;

/// The door's state for each mount connection, keyed by that connection's
/// own exporter and dropped when the connection ends.
#[derive(Clone, Default)]
pub(crate) struct Door {
    connections: Arc<Mutex<HashMap<Exporter, Connection>>>,
}

#[derive(Default)]
struct Connection {
    /// The attachment the bridge began on this connection, until answered.
    pending: Option<String>,
    attached: bool,
    views: HashMap<i32, Arc<ViewPin>>,
    /// The bridge's challenge epoch, spent by the first Desktop attempt.
    desktop_epoch: Option<String>,
    self_read: Option<SelfRead>,
    publications: HashMap<String, (Arc<tokio::sync::Mutex<Box<dyn Source>>>, Arc<BTreeSet<String>>)>,
    progress: HashMap<Uuid, Arc<LiveProgress>>,
}

struct ViewPin {
    instance: Uuid,
    container: String,
    sent: String,
}

struct SelfRead {
    operation: Uuid,
    verified: Option<tokio::time::Instant>,
}

// Only the result of dispatch's operation- and schema-checked terminal
// receipt reaches here. BindCurrentContainer established the actor, and
// the bridge's own challenge ties that actor to this carrier's exact login.
// Retain neither the response nor a grant snapshot.
fn own_epoch(result: &Value) -> Option<String> {
    let identity = &result["identity"];
    let key = identity["wireguard_pubkey"].as_str()?;
    let session = identity["session_id"].as_str()?;
    let principal = result["principal_id"].as_str()?;
    let genesis = identity["genesis"].as_str()?;
    if key.is_empty() || genesis.is_empty() || identity["active"] != true
        || identity["principal_kind"] != "human"
        || op_identity::session::derive_session_id(key) != session
        || op_identity::session::derive_principal_id(key) != principal
    {
        return None;
    }
    Some(crate::desktop_provider::session_epoch(session, genesis))
}

fn route() -> CallRoute {
    CallRoute::Bus { address: PLUGIN_BUS.into(), session: String::new() }
}

fn internal(error: impl std::fmt::Display) -> Status {
    Status::internal(error.to_string())
}

/// The mounted carrier and exporter the TLS door put on this request. Only a
/// connection that arrived through this container's own carrier has them.
fn carried<T>(request: &Request<T>) -> Result<(MountedBrowser, Exporter), Status> {
    let browser = request
        .extensions()
        .get::<MountedBrowser>()
        .cloned()
        .ok_or_else(|| Status::permission_denied("the mount is served only through the identity's door"))?;
    let exporter = request
        .extensions()
        .get::<Exporter>()
        .copied()
        .ok_or_else(|| Status::permission_denied("this connection has no exporter"))?;
    Ok((browser, exporter))
}

/// One surface of this container's own mount.
fn open(surface: Surface) -> anyhow::Result<MountedNamespace> {
    match surface {
        Surface::Our => {
            let mount = crate::container_ui::open_own_mount(Path::new(NATIVE_MOUNT))?;
            let plugins = mount.plugins()?;
            anyhow::ensure!(plugins.iter().all(|p| native_plugin(Surface::Our, p)), "native projection contains another surface or client context");
            Ok(mount)
        },
        Surface::Binary => {
            let mut refused = Vec::new();
            for path in BINARY_MOUNTS {
                match MountedNamespace::open_for_identity_mode(Path::new(path), IdentityMode::GuestKernel, None) {
                    Ok(mount) => {
                        anyhow::ensure!(mount.plugins()?.iter().all(|p| native_plugin(Surface::Binary, p)), "invalid binary projection");
                        return Ok(mount);
                    },
                    Err(error) => refused.push(format!("{path}: {error:#}")),
                }
            }
            anyhow::bail!("no binary surface is mounted ({})", refused.join("; "))
        }
    }
}

fn native_plugin(surface: Surface, plugin: &str) -> bool {
    match surface {
        Surface::Our => !matches!(plugin, "threetched" | "browser_desktop"),
        Surface::Binary => plugin == "threetched",
    }
}

/// The view the mount is sent: every plugin's public object as its canonical
/// bytes, keyed by content hash, and a body naming them that hashes to the
/// view id. The field order is the store's view body, so the mount's own
/// store rewrites it to the same id.
#[derive(serde::Serialize)]
struct ViewBody<'a> {
    format: &'a Value,
    source_catalog_hash: &'a Value,
    source_catalog_generation: &'a Value,
    parent_view: Option<String>,
    objects: BTreeMap<String, String>,
}

fn bundle(mount: &MountedNamespace) -> anyhow::Result<proto::ViewBundle> {
    let view = mount.catalog_view()?.clone();
    let mut objects = HashMap::new();
    let mut names = BTreeMap::new();
    for plugin in mount.plugins()? {
        let bytes = serde_json::to_vec(&mount.object(&plugin)?)?;
        let hash = blake3::hash(&bytes).to_hex().to_string();
        names.insert(plugin, hash.clone());
        objects.insert(hash, bytes);
    }
    let view_body = serde_json::to_vec(&ViewBody {
        format: &view["format"],
        source_catalog_hash: &view["source_catalog_hash"],
        source_catalog_generation: &view["source_catalog_generation"],
        parent_view: None,
        objects: names,
    })?;
    Ok(proto::ViewBundle { view_id: blake3::hash(&view_body).to_hex().to_string(), view_body, objects })
}

fn open_native_publication_view(id: &str, catalog: &str, generation: u64) -> anyhow::Result<MountedNamespace> {
    let mount = open(Surface::Our)?;
    let view = mount.catalog_view()?;
    anyhow::ensure!(mount.view_id()? == id && view["source_catalog_hash"].as_str() == Some(catalog) && view["source_catalog_generation"].as_u64() == Some(generation), "native projection changed");
    Ok(mount)
}

fn filter_native_pins(document: &[u8], plugins: &BTreeSet<String>) -> anyhow::Result<Vec<u8>> {
    let mut pins: _3tched_fs::publication::PluginPins = serde_json::from_slice(document)?;
    pins.retain(|p, _| plugins.contains(p));
    Ok(serde_json::to_vec(&pins)?)
}

fn surface(code: i32) -> Result<Surface, Status> {
    surface_of(code).ok_or_else(|| Status::invalid_argument("no such surface"))
}

fn publication(reply: Reply) -> Result<Response<proto::PublicationReply>, Status> {
    Ok(Response::new(proto::PublicationReply { reply: Some(reply) }))
}

impl Door {
    fn with<R>(&self, exporter: &Exporter, act: impl FnOnce(&mut Connection) -> R) -> Result<R, Status> {
        let mut connections = self.connections.lock().map_err(|_| Status::internal("mount state unavailable"))?;
        let connection = connections
            .get_mut(exporter)
            .ok_or_else(|| Status::unauthenticated("this connection has not attached"))?;
        Ok(act(connection))
    }

    /// The exporter of an attached connection. Anything else is refused
    /// before it reaches the bus.
    fn admit<T>(&self, request: &Request<T>) -> Result<Exporter, Status> {
        let (_, exporter) = carried(request)?;
        if self.with(&exporter, |connection| connection.attached)? {
            Ok(exporter)
        } else {
            Err(Status::unauthenticated("this connection has not attached"))
        }
    }

    /// The sealed declaration a method reference names, while the container's
    /// view is still the one the mount was sent.
    /// A reference this connection cannot match to its pinned view answers
    /// ABORTED before any effect, so the mount replicates on this connection
    /// again and then repeats the request or remounts.
    async fn declaration(&self, exporter: &Exporter, method: &proto::MethodRef) -> Result<MethodDecl, Status> {
        let surface = surface(method.surface)?;
        let pinned = self.with(exporter, |connection| connection.views.get(&method.surface).cloned())?;
        let pinned = pinned.ok_or_else(|| Status::aborted("this connection has not replicated that surface"))?;
        if pinned.sent != method.view_id {
            return Err(Status::aborted("the mount projects another view; replicate again"));
        }
        let (plugin, name) = (method.plugin_id.clone(), method.method.clone());
        if !native_plugin(surface, &plugin) {
            return Err(Status::permission_denied("method is not on this native surface"));
        }
        tokio::task::spawn_blocking(move || -> Result<MethodDecl, Status> {
            let mount = open(surface).map_err(|error| Status::unavailable(format!("{error:#}")))?;
            if mount.view_id().map_err(internal)? != pinned.container
                || mount.instance_uuid().map_err(internal)? != pinned.instance
            {
                return Err(Status::aborted("the identity's view changed; replicate again"));
            }
            mount.method_decl(&plugin, &name).map_err(|error| Status::not_found(format!("{error:#}")))
        })
        .await
        .map_err(internal)?
    }

    fn source(&self, exporter: &Exporter, handle: &str) -> Result<Option<(Arc<tokio::sync::Mutex<Box<dyn Source>>>, Arc<BTreeSet<String>>)>, Status> {
        self.with(exporter, |connection| connection.publications.get(handle).cloned())
    }
}

#[async_trait::async_trait]
impl proto::remote_mount_server::RemoteMount for Door {
    async fn challenge(&self, request: Request<proto::ChallengeRequest>) -> Result<Response<proto::WireRecord>, Status> {
        let (browser, exporter) = carried(&request)?;
        {
            let mut connections = self.connections.lock().map_err(|_| Status::internal("mount state unavailable"))?;
            if connections.contains_key(&exporter) {
                return Err(Status::failed_precondition("this connection already began its attachment"));
            }
            connections.insert(exporter, Connection::default());
        }
        // The connection's state goes with the connection.
        let (connections, mut ended) = (self.connections.clone(), browser.clone());
        tokio::spawn(async move {
            ended.cancelled().await;
            if let Ok(mut connections) = connections.lock() {
                connections.remove(&exporter);
            }
        });
        let begun = mounted(browser, BEGIN, json!({ "subprotocol": Subprotocol::Mount.name() }))
            .await
            .map_err(|error| Status::permission_denied(format!("{error:#}")))?;
        let attachment = text(&begun, "attachment_id").map_err(internal)?;
        let record = wire::parse_bytes(&text(&begun, "challenge").map_err(internal)?).map_err(internal)?;
        // This is the local mounted challenge, not the peer's echoed proof.
        let challenge: Value = serde_json::from_slice(&record)
            .map_err(|_| Status::internal("invalid mount challenge"))?;
        let epoch = text(&challenge["body"], "session_epoch")
            .map_err(|_| Status::internal("missing mount session epoch"))?;
        self.with(&exporter, |connection| {
            connection.pending = Some(attachment);
            connection.desktop_epoch = Some(epoch);
        })?;
        Ok(Response::new(proto::WireRecord { record }))
    }

    async fn attach(&self, request: Request<proto::WireRecord>) -> Result<Response<proto::WireRecord>, Status> {
        let (browser, exporter) = carried(&request)?;
        let attachment = self
            .with(&exporter, |connection| connection.pending.take())?
            .ok_or_else(|| Status::failed_precondition("no challenge is pending on this connection"))?;
        let completed = mounted(browser, COMPLETE, json!({
            "attachment_id": attachment,
            "proof": wire::encode_bytes(&request.get_ref().record),
            "exporter": wire::encode_bytes(&exporter.0),
        }))
        .await
        .map_err(|error| Status::permission_denied(format!("{error:#}")))?;
        let record = wire::parse_bytes(&text(&completed, "attached").map_err(internal)?).map_err(internal)?;
        self.with(&exporter, |connection| connection.attached = true)?;
        Ok(Response::new(proto::WireRecord { record }))
    }

    async fn get_view(&self, request: Request<proto::ViewRequest>) -> Result<Response<proto::ViewBundle>, Status> {
        let exporter = self.admit(&request)?;
        let code = request.get_ref().surface;
        let surface = surface(code)?;
        let (pin, bundle) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let mount = open(surface)?;
            let bundle = bundle(&mount)?;
            let pin = ViewPin {
                instance: mount.instance_uuid()?,
                container: mount.view_id()?.to_owned(),
                sent: bundle.view_id.clone(),
            };
            Ok((Arc::new(pin), bundle))
        })
        .await
        .map_err(internal)?
        .map_err(|error| Status::unavailable(format!("{error:#}")))?;
        self.with(&exporter, |connection| {
            if code == proto::Surface::Our as i32 {
                connection.self_read = None;
            }
            connection.views.insert(code, pin);
        })?;
        Ok(Response::new(bundle))
    }

    async fn authorize(&self, request: Request<proto::MethodRef>) -> Result<Response<proto::Outcome>, Status> {
        let exporter = self.admit(&request)?;
        let method = request.into_inner();
        let declaration = self.declaration(&exporter, &method).await?;
        let result = dispatch::authorize_transport(&route(), &method.plugin_id, &method.method, &declaration).await;
        Ok(Response::new(outcome(result.map(|()| Value::Null))))
    }

    async fn call(&self, request: Request<proto::CallRequest>) -> Result<Response<proto::Outcome>, Status> {
        let exporter = self.admit(&request)?;
        let call = request.into_inner();
        let method = call.method.ok_or_else(|| Status::invalid_argument("the call names no method"))?;
        let own = method.surface == proto::Surface::Our as i32
            && method.plugin_id == SELF_PLUGIN && method.method == SELF_METHOD;
        if own {
            self.with(&exporter, |connection| connection.self_read = None)?;
        }
        let operation = Uuid::parse_str(&call.operation_id)
            .map_err(|_| Status::invalid_argument("the operation id is not a UUID"))?;
        let declaration = self.declaration(&exporter, &method).await?;
        let arguments: Value = match serde_json::from_slice(&call.arguments) {
            Ok(arguments) => arguments,
            Err(error) => return Ok(Response::new(outcome(Err(CallError::Json(error.to_string()))))),
        };
        let live = Arc::new(LiveProgress::default());
        let fresh = self.with(&exporter, |connection| {
            if connection.progress.contains_key(&operation) {
                return false;
            }
            if own && connection.desktop_epoch.is_some()
                && declaration.required_capability.as_deref() == Some(SELF_READ)
                && arguments.as_object().is_some_and(|args| args.is_empty())
                && connection.views.get(&method.surface).is_some_and(|pin| pin.sent == method.view_id)
            {
                connection.self_read = Some(SelfRead { operation, verified: None });
            }
            connection.progress.insert(operation, live.clone());
            true
        })?;
        if !fresh {
            return Err(Status::already_exists("that operation is already running on this connection"));
        }
        let result = dispatch::call_over_bus_live(
            PLUGIN_BUS,
            "",
            &method.plugin_id,
            &method.method,
            &declaration,
            arguments,
            Some(operation),
            Some(&live),
        )
        .await;
        let epoch = if own {
            result.as_ref().ok().and_then(|receipt| own_epoch(&receipt.result["result"]))
        } else {
            None
        };
        // The connection may have ended while the call ran.
        if let Ok(mut connections) = self.connections.lock()
            && let Some(connection) = connections.get_mut(&exporter)
        {
            connection.progress.remove(&operation);
            if let Some(epoch) = epoch
                && connection.desktop_epoch.as_ref() == Some(&epoch)
                && let Some(read) = &mut connection.self_read
                && read.operation == operation
            {
                read.verified = Some(tokio::time::Instant::now());
            }
        }
        Ok(Response::new(outcome(result.map(|receipt| receipt.result))))
    }

    type DesktopStream = Pin<Box<dyn futures::Stream<Item = Result<proto::WireRecord, Status>> + Send>>;

    async fn desktop(
        &self, request: Request<tonic::Streaming<proto::WireRecord>>,
    ) -> Result<Response<Self::DesktopStream>, Status> {
        let opened = tokio::time::Instant::now();
        let exporter = self.admit(&request)?;
        let (browser, _) = carried(&request)?;
        let surface = proto::Surface::Our as i32;
        // Consume even on failure. Concurrent opens and late self receipts
        // cannot arm this exporter again.
        let pin = self.with(&exporter, |connection| {
            connection.desktop_epoch.take()?;
            let verified = connection.self_read.take()?.verified?;
            if verified.elapsed() > SELF_WINDOW { return None; }
            connection.views.get(&surface).cloned()
        })?.ok_or_else(|| Status::failed_precondition("fresh attached self read required"))?;
        let method = proto::MethodRef {
            surface, view_id: pin.sent.clone(), plugin_id: SELF_PLUGIN.into(), method: SELF_METHOD.into(),
        };
        let revalidate = async {
            let declaration = self.declaration(&exporter, &method).await?;
            dispatch::authorize_transport(&route(), SELF_PLUGIN, SELF_METHOD, &declaration)
                .await.map_err(|_| Status::permission_denied("desktop self read unavailable"))?;
            if !self.with(&exporter, |connection| connection.views.get(&surface)
                .is_some_and(|current| Arc::ptr_eq(current, &pin)))?
            {
                return Err(Status::aborted("native view replaced"));
            }
            Ok(())
        };
        tokio::time::timeout(SELF_WINDOW, revalidate).await
            .map_err(|_| Status::deadline_exceeded("desktop self read expired"))??;
        let stream = desktop_native::open(browser, request.into_inner(), opened)?;
        Ok(Response::new(Box::pin(stream) as Self::DesktopStream))
    }

    type WatchProgressStream = Pin<Box<dyn futures::Stream<Item = Result<proto::ProgressChunk, Status>> + Send>>;

    async fn watch_progress(&self, request: Request<proto::OperationRef>) -> Result<Response<Self::WatchProgressStream>, Status> {
        let exporter = self.admit(&request)?;
        let operation = Uuid::parse_str(&request.get_ref().operation_id)
            .map_err(|_| Status::invalid_argument("the operation id is not a UUID"))?;
        let connections = self.connections.clone();
        let deadline = tokio::time::Instant::now() + PROGRESS_START;
        let stream = futures::stream::unfold((None::<Vec<u8>>, false), move |(last, seen)| {
            let connections = connections.clone();
            async move {
                let mut seen = seen;
                loop {
                    let live = connections
                        .lock()
                        .ok()
                        .and_then(|connections| connections.get(&exporter).and_then(|c| c.progress.get(&operation).cloned()));
                    match live {
                        // Begun and finished, or never begun in time.
                        None if seen || tokio::time::Instant::now() > deadline => return None,
                        None => {}
                        Some(live) => {
                            seen = true;
                            if let Some(document) = live.read()
                                && last.as_ref() != Some(&document)
                            {
                                let chunk = proto::ProgressChunk { document: document.clone() };
                                return Some((Ok(chunk), (Some(document), true)));
                            }
                        }
                    }
                    tokio::time::sleep(PROGRESS_POLL).await;
                }
            }
        });
        Ok(Response::new(Box::pin(stream) as Self::WatchProgressStream))
    }

    async fn open_publication(&self, request: Request<proto::PublicationOpen>) -> Result<Response<proto::PublicationReply>, Status> {
        let exporter = self.admit(&request)?;
        let open = request.into_inner();
        if surface(open.surface)? != Surface::Our {
            return publication(Reply::Errno(libc::EACCES));
        }
        let pinned = self.with(&exporter, |connection| connection.views.get(&open.surface).cloned())?
            .ok_or_else(|| Status::aborted("replicate the native projection before opening publications"))?;
        let (catalog, generation) = (open.catalog.clone(), open.generation);
        let plugins = tokio::task::spawn_blocking(move || -> anyhow::Result<BTreeSet<String>> {
            let mount = open_native_publication_view(&pinned.container, &catalog, generation)?;
            Ok(mount.plugins()?.into_iter().collect())
        }).await.map_err(internal)?.map_err(|error| Status::aborted(format!("{error:#}")))?;
        let plugins = Arc::new(plugins);
        match dispatch::publication(PLUGIN_BUS, "", &open.catalog, open.generation).await {
            Ok(source) => {
                let handle = Uuid::new_v4().to_string();
                let source = Arc::new(tokio::sync::Mutex::new(source));
                self.with(&exporter, |connection| connection.publications.insert(handle.clone(), (source, plugins)))?;
                publication(Reply::Handle(handle))
            }
            Err(errno) => publication(Reply::Errno(errno)),
        }
    }

    async fn query_publication(&self, request: Request<proto::PublicationQuery>) -> Result<Response<proto::PublicationReply>, Status> {
        let exporter = self.admit(&request)?;
        let query = request.into_inner();
        let Some((source, plugins)) = self.source(&exporter, &query.handle)? else {
            return publication(Reply::Errno(libc::EBADF));
        };
        let Ok(selection) = serde_json::from_slice::<Selection>(&query.request) else {
            return publication(Reply::Errno(libc::EINVAL));
        };
        if selection.plugin().is_some_and(|p| !plugins.contains(p)) {
            return publication(Reply::Errno(libc::EACCES));
        }
        let list = matches!(&selection, Selection::Catalog | Selection::Next | Selection::SubscribeConfirmations(_));
        let mut source = source.lock().await;
        publication(match source.query(selection, query.schema_pin).await {
            Ok(document) if list => match filter_native_pins(&document, &plugins) {
                Ok(filtered) => Reply::Document(filtered), Err(_) => Reply::Errno(libc::EIO),
            },
            Ok(document) => Reply::Document(document),
            Err(errno) => Reply::Errno(errno),
        })
    }

    async fn wait_publication(&self, request: Request<proto::PublicationHandle>) -> Result<Response<proto::PublicationReply>, Status> {
        let exporter = self.admit(&request)?;
        let Some((source, _)) = self.source(&exporter, &request.get_ref().handle)? else {
            return publication(Reply::Errno(libc::EBADF));
        };
        let readiness = source.lock().await.readiness();
        publication(match readiness {
            Ok(readiness) => match readiness.wait().await {
                Ok(ready) => Reply::Ready(ready),
                Err(errno) => Reply::Errno(errno),
            },
            Err(errno) => Reply::Errno(errno),
        })
    }

    async fn close_publication(&self, request: Request<proto::PublicationHandle>) -> Result<Response<proto::PublicationReply>, Status> {
        let exporter = self.admit(&request)?;
        let handle = request.into_inner().handle;
        let closed = self.with(&exporter, |connection| connection.publications.remove(&handle).is_some())?;
        publication(Reply::Closed(closed))
    }
}

#[cfg(test)]
mod context_tests {
    use super::*;
    #[test]
    fn remote_native_view_does_not_expose_browser_desktop_or_cross_the_binary_surface() {
        assert!(native_plugin(Surface::Our, "linux_desktop"));
        assert!(native_plugin(Surface::Our, "media_player"));
        assert!(native_plugin(Surface::Our, "identity_sled"));
        assert!(!native_plugin(Surface::Our, "browser_desktop"));
        assert!(!native_plugin(Surface::Our, "threetched"));
        assert!(native_plugin(Surface::Binary, "threetched"));
        assert!(!native_plugin(Surface::Binary, "linux_desktop"));
        let plugins = BTreeSet::from(["linux_desktop".to_owned(), "identity_sled".to_owned()]);
        let filtered = filter_native_pins(br#"{"browser_desktop":"p1","identity_sled":"p2","linux_desktop":"p3"}"#, &plugins).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&filtered).unwrap(), json!({"identity_sled":"p2","linux_desktop":"p3"}));
    }
}
