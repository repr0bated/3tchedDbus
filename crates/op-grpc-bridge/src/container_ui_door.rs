//! The container's own browser door: UI assets and the four RPCs the UI uses.
//!
//! The container is the identity. Every call here is one write to the
//! container's own 3tchedFS `call` file and every read is a read of that mount
//! (docs/FUSEFS.md §12), so identity is the mount's and never a value from the
//! request. This module holds no caller, grant, credential or `Runtime`: a call
//! file is admitted, tracked and receipted by the mount's normal path.
//!
//! The mount's read-only publication descriptor carries both committed wakes and
//! atomic public observations; the application has no connection to the host.
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, Ordering};

use _3tched_fs::model::{MethodDecl, PluginSchema};
use _3tched_fs::mounted::{DesktopGuard, DesktopPhase, MountedDiagnostic, MountedNamespace};
use _3tched_fs::publication::{HEARTBEAT, PluginPins, Reader, Request as Select};
use prost::Message;
use anyhow::{Context, Result, ensure};
use op_plugins::state_plugins::chat_sdk::TurnStatus;
use serde_json::{Value, json};
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tower::Layer;

use crate::core::{json_to_proto_value, proto_value_to_json};
use crate::proto::plugin_service_server::{PluginService, PluginServiceServer};
use crate::proto::state_sync_server::{StateSync, StateSyncServer};
use crate::proto::{
    BatchMutateRequest, BatchMutateResponse, CallMethodRequest, CallMethodResponse, ChangeType,
    ErrorCode, GetPropertyRequest, GetPropertyResponse, GetSchemaRequest, GetSchemaResponse,
    GetStateRequest, GetStateResponse, ListPluginsResponse, MutateRequest, MutateResponse,
    PluginInfo, SetPropertyRequest, SetPropertyResponse, Signal, StateChange, StateFrameKind,
    SubscribeRequest, SubscribeSignalsRequest,
};

#[path = "desktop_turn.rs"]
mod desktop_turn;
#[path = "desktop_native.rs"]
mod desktop_native;
#[path = "provider_socket.rs"]
mod provider_socket;
#[path = "mount_door.rs"]
mod mount_door;

const MAX_BLOCKING_MOUNT_WORK: usize = 32;

fn guest_address(setting: Option<&str>) -> Result<SocketAddr> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
    ensure!(setting == Some("127.0.0.1:8443"), "guest UI requires OP_UI_LISTEN=127.0.0.1:8443");
    Ok(addr)
}

/// The mounted operations this door uses; a seam for tests without FUSE.
pub(crate) trait UiNamespace: Send + Sync {
    /// Reading the verified view checks the binding; FUSE can check it without
    /// materializing the full catalog again.
    fn verify_binding(&self) -> Result<()> {
        self.view().map(drop)
    }
    fn verify_attachment(&self) -> Result<()> {
        self.verify_binding()
    }
    fn view(&self) -> Result<Value>;
    fn schema(&self, plugin: &str) -> Result<PluginSchema>;
    /// One method's declaration, resolved through the mount's per-operation
    /// index. The default falls back to the full schema; the guest mount
    /// overrides it so a call never parses the whole sealed schema.
    fn method_decl(&self, plugin: &str, method: &str) -> Result<MethodDecl> {
        self.schema(plugin)?
            .methods
            .get(method)
            .cloned()
            .context("operation is not declared in the mounted catalog")
    }
    fn call_view(&self) -> Result<Value> { self.view() }
    fn publication(&self, selection: Select) -> Result<Vec<u8>>;
    fn wait_publication(&self) -> Result<bool>;
    fn close_publication(&self);
    fn invoke(&self, path: &str, arguments: Value) -> Result<Value>;
    fn read_tls(&self, _browser: &crate::tls_door::MountedBrowser) -> Result<Value> {
        anyhow::bail!("current browser carrier unavailable")
    }
    fn confirmations(&self, _browser: &crate::tls_door::MountedBrowser) -> Result<Select> {
        anyhow::bail!("current browser carrier unavailable")
    }
    fn decide(&self, _browser: &crate::tls_door::MountedBrowser, _arguments: Value) -> Result<Value> {
        anyhow::bail!("current browser carrier unavailable")
    }
    fn invoke_settings(&self, path: &str, arguments: Value) -> Result<Value> {
        self.invoke(path, arguments)
    }
    /// `invoke`, handing each progress document the running call publishes
    /// to `progress`, and asking the call to stop once `cancel` is set. A
    /// mount that publishes none behaves as `invoke`.
    fn invoke_streaming(
        &self,
        path: &str,
        arguments: Value,
        _progress: &mut (dyn FnMut(&[u8]) + Send),
        _cancel: &AtomicBool,
    ) -> Result<Value> {
        self.invoke(path, arguments)
    }
}

struct GuestNamespace {
    mount: MountedNamespace,
    publication: std::sync::Mutex<Option<Reader>>,
    // dup of the same open file description, not another native binding.
    readiness: Reader,
}

impl UiNamespace for GuestNamespace {
    fn verify_binding(&self) -> Result<()> {
        self.mount.verify_binding()?;
        self.publication(Select::Check).map(drop)
    }
    fn verify_attachment(&self) -> Result<()> {
        self.mount.verify_attachment()?;
        self.publication(Select::Check).map(drop)
    }
    fn view(&self) -> Result<Value> {
        let visible: PluginPins = serde_json::from_slice(&self.publication(Select::Catalog)?)?;
        let mut view = self.call_view()?;
        let objects = view["objects"].as_object_mut().context("missing mounted catalog")?;
        ensure!(visible.keys().all(|p| objects.contains_key(p)), "publication outside pinned view");
        objects.retain(|p, _| visible.contains_key(p));
        view["publication_schema_hashes"] = serde_json::to_value(visible)?;
        Ok(view)
    }
    fn schema(&self, plugin: &str) -> Result<PluginSchema> {
        self.mount.schema(plugin)
    }
    fn method_decl(&self, plugin: &str, method: &str) -> Result<MethodDecl> {
        self.mount.method_decl(plugin, method)
    }
    fn call_view(&self) -> Result<Value> { self.mount.catalog_view().cloned() }
    fn publication(&self, selection: Select) -> Result<Vec<u8>> {
        self.mount.verify_attachment()?;
        let bytes = self.publication.lock().map_err(|_| anyhow::anyhow!("publication descriptor poisoned"))?
            .as_mut().context("publication descriptor closed")?.query(selection)?;
        self.mount.verify_attachment()?;
        Ok(bytes)
    }
    fn wait_publication(&self) -> Result<bool> {
        self.mount.verify_attachment()?;
        let ready = self.readiness.wait()?;
        self.mount.verify_attachment()?;
        Ok(ready)
    }
    fn close_publication(&self) {
        let _ = self.readiness.end();
        if let Ok(mut reader) = self.publication.lock() { reader.take(); }
    }
    fn invoke(&self, path: &str, arguments: Value) -> Result<Value> {
        // Approval is its own call in the chat flow, before this one.
        self.mount.invoke(path, arguments, true)
    }
    fn read_tls(&self, browser: &crate::tls_door::MountedBrowser) -> Result<Value> {
        browser.read_tls(&self.mount)
    }
    fn confirmations(&self, browser: &crate::tls_door::MountedBrowser) -> Result<Select> {
        browser.confirmations(&self.mount)
    }
    fn decide(&self, browser: &crate::tls_door::MountedBrowser, arguments: Value) -> Result<Value> {
        browser.decide(&self.mount, arguments)
    }
    fn invoke_settings(&self, path: &str, arguments: Value) -> Result<Value> {
        self.mount.invoke_settings(path, arguments, crate::desktop_workspace::agent::stop_for_target)
    }
    fn invoke_streaming(
        &self,
        path: &str,
        arguments: Value,
        progress: &mut (dyn FnMut(&[u8]) + Send),
        cancel: &AtomicBool,
    ) -> Result<Value> {
        self.mount.invoke_streaming(
            path,
            arguments,
            true,
            |bytes| progress(bytes),
            cancel,
        )
    }
}

type Open = Arc<dyn Fn() -> Result<Box<dyn UiNamespace>> + Send + Sync>;

#[derive(Clone)]
pub(crate) struct UiService {
    open: Open,
    permits: Arc<Semaphore>,
    wait_permits: Arc<Semaphore>,
}

impl UiService {
    pub(crate) fn new(mount: PathBuf) -> Self {
        Self::with_opener(
            Arc::new(move || {
                let (mount, reader) = crate::container_ui::open_publications(&mount)?;
                let readiness = reader.duplicate()?;
                Ok(Box::new(GuestNamespace { mount, publication: std::sync::Mutex::new(Some(reader)), readiness }) as Box<dyn UiNamespace>)
            }),
        )
    }

    fn with_opener(open: Open) -> Self {
        Self {
            open,
            permits: Arc::new(Semaphore::new(MAX_BLOCKING_MOUNT_WORK)),
            wait_permits: Arc::new(Semaphore::new(MAX_BLOCKING_MOUNT_WORK)),
        }
    }

    /// Open the mount afresh for each request: no schema or state is cached,
    /// and a remounted view is picked up. Kernel FUSE I/O never runs on an
    /// async worker.
    async fn on_mount<T: Send + 'static>(
        &self,
        work: impl FnOnce(&dyn UiNamespace) -> Result<T, Status> + Send + 'static,
    ) -> Result<T, Status> {
        let open = self.open.clone();
        self.blocking(move || {
            let namespace = open().map_err(mount_unavailable)?;
            work(namespace.as_ref())
        })
        .await
    }

    async fn on_read<T: Send + 'static>(
        &self, work: impl FnOnce(&dyn UiNamespace) -> Result<T, Status> + Send + 'static,
    ) -> Result<T, Status> {
        self.on_mount(move |root| {
            let result = work(root)?;
            root.verify_binding().map_err(publication_failed)?;
            Ok(result)
        }).await
    }

    async fn pin(&self) -> Result<PinnedUi, Status> {
        let open = self.open.clone();
        let root: Arc<dyn UiNamespace> = self
            .blocking(move || open().map(Arc::from).map_err(mount_unavailable))
            .await?;
        Ok(PinnedUi { service: self.clone(), root })
    }

    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, Status> + Send + 'static,
    ) -> Result<T, Status> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("container mount is busy"))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| Status::internal("container mount worker failed"))?
    }
}

fn mount_unavailable(error: anyhow::Error) -> Status {
    if interrupted_mount(&error) {
        return publication_failed(error);
    }
    tracing::warn!(error = %format!("{error:#}"), "container mount binding unavailable");
    Status::failed_precondition("container mount binding is unavailable")
}

/// One verified root for an entire subscription or turn, never an opener.
#[derive(Clone)]
struct PinnedUi {
    service: UiService,
    root: Arc<dyn UiNamespace>,
}

struct EndPublication(Arc<dyn UiNamespace>);
impl Drop for EndPublication {
    fn drop(&mut self) {
        // Interrupt a kernel readiness wait even when its worker (or a
        // separately receipted call) still holds this same description.
        let root = self.0.clone();
        tokio::task::spawn_blocking(move || root.close_publication());
    }
}

impl PinnedUi {
    async fn on_mount<T: Send + 'static>(
        &self,
        work: impl FnOnce(&dyn UiNamespace) -> Result<T, Status> + Send + 'static,
    ) -> Result<T, Status> {
        let root = self.root.clone();
        self.service.blocking(move || {
            let result = work(root.as_ref())?;
            root.verify_binding().map_err(publication_failed)?;
            Ok(result)
        }).await
    }

    async fn verify(&self) -> Result<(), Status> {
        self.on_mount(|_| Ok(())).await
    }

    // Validate after backpressure and immediately before delivery. A stalled
    // receiver must not keep an obsolete mount's call alive either.
    async fn send<T: Send>(&self, tx: &mpsc::Sender<T>, item: T) -> Result<(), Status> {
        loop {
            let slot = tokio::time::timeout(HEARTBEAT, tx.reserve()).await;
            // Metadata rendering itself reads the view manifest. Check the
            // kernel attachment per chunk and the full declaration on idle.
            if let Ok(slot) = slot {
                let root = self.root.clone();
                self.service.blocking(move || root.verify_attachment().map_err(mount_unavailable)).await?;
                slot.map_err(|_| Status::cancelled("stream closed"))?.send(item);
                return Ok(());
            }
            self.verify().await?;
        }
    }
}

fn read_failed(error: anyhow::Error) -> Status {
    if interrupted_mount(&error) {
        return publication_failed(error);
    }
    tracing::warn!(error = %format!("{error:#}"), "container mount read failed");
    Status::failed_precondition("container mount read failed")
}

fn view_plugins(view: &Value) -> Result<Vec<String>, Status> {
    Ok(view["objects"]
        .as_object()
        .ok_or_else(|| Status::unavailable("mounted catalog is absent"))?
        .keys()
        .cloned()
        .collect())
}

fn mounted_schema(
    namespace: &dyn UiNamespace,
    view: &Value,
    plugin: &str,
) -> Result<PluginSchema, Status> {
    if view["objects"].get(plugin).is_none() {
        return Err(Status::not_found(
            "plugin is absent from the container mount",
        ));
    }
    namespace.schema(plugin).map_err(read_failed)
}

/// The sealed JSON omits defaults the mount writes out. Decode it the way the
/// mount does (`from_sealed`) and compare in the mount's typed form.
pub(crate) fn enforces(sealed: Option<&Value>, mounted: &Value) -> bool {
    sealed
        .and_then(|sealed| {
            serde_json::from_value::<op_state_store::PluginSchema>(sealed.clone()).ok()
        })
        .and_then(|sealed| _3tched_fs::model::from_sealed(sealed).ok())
        .and_then(|sealed| serde_json::to_value(sealed).ok())
        .is_some_and(|sealed| sealed == *mounted)
}

fn mount_errno(error: &anyhow::Error) -> Option<i32> {
    error.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error)
}

fn interrupted_mount(error: &anyhow::Error) -> bool {
    matches!(mount_errno(error), Some(
        libc::ESTALE | libc::EBADF | libc::EPIPE | libc::ENOTCONN |
        libc::ECONNRESET | libc::ECONNREFUSED | libc::ETIMEDOUT | libc::EIO
    ))
}

fn publication_failed(error: anyhow::Error) -> Status {
    let errno = mount_errno(&error);
    let status = match errno {
        Some(libc::EOVERFLOW) => Status::data_loss("committed state stream lagged; hydrate again, do not replay calls"),
        Some(libc::EACCES | libc::EPERM) => Status::permission_denied("mounted publication no longer authorized"),
        // Discard the descriptor. A new Subscribe must pin and authorize a fresh mount.
        Some(libc::ESTALE | libc::EBADF | libc::EPIPE) => Status::unavailable("mounted publication closed or replaced"),
        _ => Status::unavailable("committed public state unavailable"),
    };
    tracing::warn!(?errno, code = ?status.code(), "mounted publication failed");
    status
}

/// Caller identity metadata is never accepted on the mounted UI door.
fn identity_header(name: &str) -> bool {
    name == op_identity::sealed_id::HTTP_HEADER_NAME
        || name == "authorization"
        || name == "x-ghostbridge-genesis"
        || name == "x-wireguard-pubkey"
        || name.starts_with("x-oracle-")
        || name.starts_with("x-opdbus-identity-")
        || name.starts_with("x-opdbus-verified-")
}

/// The browser carries no identity, so any identity metadata is refused: a
/// request can never choose who it runs as.
#[allow(clippy::result_large_err)]
fn refuse_identity(request: Request<()>) -> Result<Request<()>, Status> {
    let carries_identity = request.metadata().keys().any(|key| {
        identity_header(match key {
            tonic::metadata::KeyRef::Ascii(key) => key.as_str(),
            tonic::metadata::KeyRef::Binary(key) => key.as_str(),
        })
    });
    if carries_identity {
        return Err(Status::unauthenticated(
            "the container is the identity; identity metadata is refused",
        ));
    }
    Ok(request)
}

/// A capability named by the caller may only restate the sealed one.
#[allow(clippy::result_large_err)]
fn check_capability<'a>(
    declaration: &MethodDecl,
    named: impl IntoIterator<Item = &'a str>,
) -> Result<(), Status> {
    for capability in named {
        if declaration.required_capability.as_deref() != Some(capability) {
            return Err(Status::permission_denied(
                "capability does not match sealed method",
            ));
        }
    }
    Ok(())
}

fn unknown_outcome(detail: Value) -> CallMethodResponse {
    // Neither success nor refusal: the effect may have happened.
    CallMethodResponse {
        success: false,
        result: Some(json_to_proto_value(&detail)),
        event_id: 0,
        event_hash: String::new(),
        error: None,
    }
}

/// Map a call file's outcome the way the identity door maps a runtime outcome.
fn call_response(outcome: Result<Value>) -> (CallMethodResponse, Option<String>) {
    match outcome {
        Ok(receipt) => {
            let engine = &receipt["result"];
            (
                CallMethodResponse {
                    success: engine["success"].as_bool().unwrap_or(false),
                    result: Some(json_to_proto_value(&engine["result"])),
                    event_id: engine["terminal_event_id"].as_u64().unwrap_or(0),
                    event_hash: engine["terminal_event_hash"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    error: None,
                },
                engine["operation_id"].as_str().map(str::to_owned),
            )
        }
        Err(error) => match error.downcast_ref::<MountedDiagnostic>() {
            Some(MountedDiagnostic(diagnostic)) => {
                let operation = diagnostic["operation_id"].as_str().map(str::to_owned);
                let code = match diagnostic["stage"].as_str() {
                    Some("parse" | "validate") => ErrorCode::ValidationFailed,
                    Some("call") => ErrorCode::PermissionDenied,
                    Some("register" | "credential" | "contract" | "admission") => {
                        ErrorCode::Internal
                    }
                    // outcome_unknown, transport, executor: not a proven refusal.
                    _ => return (unknown_outcome(diagnostic.clone()), operation),
                };
                (
                    CallMethodResponse {
                        success: false,
                        result: Some(json_to_proto_value(diagnostic)),
                        event_id: 0,
                        event_hash: String::new(),
                        error: Some(crate::service::mutation_error(
                            code,
                            diagnostic["error"]
                                .as_str()
                                .unwrap_or("call refused")
                                .to_owned(),
                        )),
                    },
                    operation,
                )
            }
            // The descriptor may already have dispatched; never a refusal.
            None => {
                tracing::warn!(error = %format!("{error:#}"), "call file outcome unknown");
                (
                    unknown_outcome(json!({
                        "stage": "outcome_unknown",
                        "error": "call file outcome is unknown; do not retry automatically",
                    })),
                    None,
                )
            }
        },
    }
}

#[async_trait::async_trait]
impl PluginService for UiService {
    async fn list_plugins(
        &self,
        _request: Request<()>,
    ) -> Result<Response<ListPluginsResponse>, Status> {
        let plugins = self
            .on_read(|namespace| {
                let view = namespace.view().map_err(read_failed)?;
                view_plugins(&view)?
                    .into_iter()
                    .map(|id| {
                        let schema = mounted_schema(namespace, &view, &id)?;
                        Ok(PluginInfo {
                            name: schema.display_name.unwrap_or(schema.name),
                            version: schema.version,
                            description: schema.description,
                            dbus_path: op_plugins::canonical::plugin_path(&id),
                            interfaces: vec![op_plugins::canonical::plugin_interface(&id)],
                            tags: schema.tags,
                            id,
                        })
                    })
                    .collect::<Result<Vec<_>, Status>>()
            })
            .await?;
        Ok(Response::new(ListPluginsResponse { plugins }))
    }

    async fn get_schema(
        &self,
        request: Request<GetSchemaRequest>,
    ) -> Result<Response<GetSchemaResponse>, Status> {
        let req = request.into_inner();
        let schema = self
            .on_read(move |namespace| {
                let view = namespace.view().map_err(read_failed)?;
                mounted_schema(namespace, &view, &req.plugin_id)
            })
            .await?;
        Ok(Response::new(GetSchemaResponse {
            schema_json: serde_json::to_string(&schema)
                .map_err(|_| Status::internal("mounted schema is not serializable"))?,
            dialect: if req.format.is_empty() {
                "json-schema".into()
            } else {
                req.format
            },
            version: schema.version,
        }))
    }

    async fn call_method(
        &self,
        request: Request<CallMethodRequest>,
    ) -> Result<Response<CallMethodResponse>, Status> {
        let browser = request.extensions().get::<crate::tls_door::MountedBrowser>();
        if op_plugins::state_plugins::elevation::private_approval_method(
            &request.get_ref().plugin_id, &request.get_ref().method_name,
        )
            && !same_origin(request.extensions(), request.metadata())
        {
            return Err(Status::permission_denied("task approval requires the same-origin shell"));
        }
        admit_ui_call(
            &request.get_ref().plugin_id,
            &request.get_ref().method_name,
            browser.is_some(),
        )?;
        let context = if request.get_ref().plugin_id == "tls" && request.get_ref().method_name == "get_connection" {
            Some(MountedCall::Tls(browser.cloned()
                .ok_or_else(|| Status::permission_denied("current mounted TLS stream required"))?))
        } else if crate::ui_decision::is_decision(&request.get_ref().plugin_id, &request.get_ref().method_name) {
            if !same_origin(request.extensions(), request.metadata()) {
                return Err(Status::permission_denied("a proposal decision requires the same-origin shell"));
            }
            Some(MountedCall::Decision(browser.cloned()
                .ok_or_else(|| Status::permission_denied("a proposal decision requires the live browser connection"))?))
        } else { None };
        // The call file allocates its own operation id; do not accept one and
        // silently ignore it.
        if request.metadata().contains_key("x-opdbus-operation-id") {
            return Err(Status::invalid_argument(
                "the call file allocates the operation id",
            ));
        }
        let mut named = Vec::new();
        for value in request.metadata().get_all("x-opdbus-capability") {
            named.push(
                value
                    .to_str()
                    .map_err(|_| Status::permission_denied("invalid capability"))?
                    .to_owned(),
            );
        }
        let req = request.into_inner();
        if !req.capability_id.is_empty() {
            named.push(req.capability_id);
        }
        if !req.object_path.is_empty()
            && req.object_path != op_plugins::canonical::plugin_path(&req.plugin_id)
        {
            return Err(Status::invalid_argument(
                "method target is not the canonical plugin object",
            ));
        }
        let arguments = match req.arguments.as_slice() {
            [] => json!({}),
            [argument] => proto_value_to_json(argument),
            _ => {
                return Err(Status::invalid_argument(
                    "sealed methods require one named argument object",
                ));
            }
        };
        let (plugin, method) = (req.plugin_id, req.method_name);
        let (response, operation) = self
            .on_mount(move |root| Self::call_mounted(root, plugin, method, arguments, named, context))
            .await?;
        let mut response = Response::new(response);
        if let Some(operation) = operation {
            response.metadata_mut().insert(
                "x-opdbus-operation-id",
                operation
                    .parse()
                    .map_err(|_| Status::internal("operation receipt metadata invalid"))?,
            );
        }
        Ok(response)
    }

    async fn get_property(
        &self,
        _request: Request<GetPropertyRequest>,
    ) -> Result<Response<GetPropertyResponse>, Status> {
        Err(not_served())
    }

    async fn set_property(
        &self,
        _request: Request<SetPropertyRequest>,
    ) -> Result<Response<SetPropertyResponse>, Status> {
        Err(not_served())
    }

    type SubscribeSignalsStream = ReceiverStream<Result<Signal, Status>>;
    async fn subscribe_signals(
        &self,
        _request: Request<SubscribeSignalsRequest>,
    ) -> Result<Response<Self::SubscribeSignalsStream>, Status> {
        Err(not_served())
    }
}

fn not_served() -> Status {
    Status::unimplemented("not served on the container UI door")
}

/// The trusted plan preparer needs the full native definition, but the
/// browser only compares binding pins. Narrow the guest's copy of the
/// result before protobuf conversion, never the owner's committed receipt.
fn project_human_attachment(result: &mut Value) {
    fn project_instance(value: &mut Value) -> bool {
        let Some(instance) = value.as_object_mut() else {
            return value.is_null();
        };
        instance.retain(|key, field| match key.as_str() {
            "name" | "type" | "status" => field.is_string(),
            "config" => {
                let Some(config) = field.as_object_mut() else {
                    return false;
                };
                config.retain(|name, pin| name == "volatile.uuid" && pin.is_string());
                true
            }
            _ => false,
        });
        true
    }

    let Some(fields) = result.as_object_mut() else {
        *result = Value::Null;
        return;
    };
    fields.retain(|key, value| match key.as_str() {
        "previous_instance" | "previous_native_instance" => project_instance(value),
        "identity" => {
            let Some(identity) = value.as_object_mut() else {
                return false;
            };
            identity.retain(|name, field| match name.as_str() {
                "session_id" | "wireguard_pubkey" | "principal_kind" => field.is_string(),
                "instance" => project_instance(field),
                _ => false,
            });
            true
        }
        "session_id" | "wireguard_pubkey" | "expected_revision_operation_id"
        | "previous_instance_etag" | "plan_sha256" | "operation_id" | "desktop_mode" => {
            value.is_string()
        }
        "expected_revision" | "committed_revision" => value.is_u64(),
        "replayed" => value.is_boolean(),
        _ => false,
    });
}

impl UiService {
    /// One sealed method call through this container's mount. With a live
    /// view, each progress document the running call publishes is sent on,
    /// and the call is asked to stop once its cancel flag is set.
    fn call_mounted(
        namespace: &dyn UiNamespace,
        plugin: String,
        method: String,
        arguments: Value,
        named: Vec<String>,
        live: Option<MountedCall>,
    ) -> Result<(CallMethodResponse, Option<String>), Status> {
        let view = namespace.call_view().map_err(read_failed)?;
        if view["objects"].get(&plugin).is_none() {
            return Err(Status::not_found("plugin is absent from the container mount"));
        }
        // Per-operation index only: a call never parses the plugin's whole
        // sealed schema to find one method's declaration.
        let declaration = namespace
            .method_decl(&plugin, &method)
            .map_err(|_| Status::not_found("method is absent"))?;
        check_capability(&declaration, named.iter().map(String::as_str))?;
        _3tched_fs::dispatch::validate_arguments(&declaration, &arguments).map_err(|error| {
            if plugin == DESKTOP_STATE {
                Status::invalid_argument("invalid desktop settings")
            } else {
                Status::invalid_argument(error.to_string())
            }
        })?;
        let path = format!(
            "plugins/{}/operations/{}/call",
            _3tched_fs::namespace::encode_component(&plugin),
            _3tched_fs::namespace::encode_component(&method)
        );
        let human_attachment = plugin == "identity_sled"
            && matches!(method.as_str(), "inspect_provision_preflight" | "provision_container")
            && arguments["creation_mode"] == "attach_existing_human";
        let mut outcome = if plugin == DESKTOP_STATE && method == "set_mode" {
            if live.is_some() {
                return Err(Status::invalid_argument("desktop settings are not a streamed call"));
            }
            namespace.invoke_settings(&path, arguments)
        } else { match live {
            Some(MountedCall::Tls(browser)) => namespace.read_tls(&browser),
            Some(MountedCall::Decision(browser)) => namespace.decide(&browser, arguments),
            Some(MountedCall::Streaming(LiveCall { progress, cancel })) => {
                if cancel.load(Ordering::Acquire) {
                    return Err(Status::cancelled("turn ended before dispatch"));
                }
                namespace.invoke_streaming(
                    &path,
                    arguments,
                    &mut |bytes: &[u8]| { let _ = progress.blocking_send(bytes.to_vec()); },
                    &cancel,
                )
            }
            None => namespace.invoke(&path, arguments),
        } };
        // A mounted diagnostic can include the rejected document. Do not
        // forward it or let the generic error logger print a confirmation.
        if plugin == DESKTOP_STATE && let Err(error) = &outcome {
            if let Some(MountedDiagnostic(diagnostic)) = error.downcast_ref::<MountedDiagnostic>() {
                let mut safe = json!({"stage": diagnostic["stage"], "error": "desktop settings refused"});
                if let Some(id) = diagnostic["operation_id"].as_str().and_then(|v| uuid::Uuid::parse_str(v).ok()) {
                    safe["operation_id"] = id.to_string().into();
                }
                outcome = Err(MountedDiagnostic(safe).into());
            } else {
                return Ok((unknown_outcome(json!({"stage":"outcome_unknown","error":"desktop settings unavailable"})), None));
            }
        }
        if human_attachment
            && let Ok(receipt) = &mut outcome
            && let Some(result) = receipt.pointer_mut("/result/result")
        {
            project_human_attachment(result);
        }
        Ok(call_response(outcome))
    }

    fn mounted_frame(namespace: &dyn UiNamespace, view: &Value, plugin: &str, selection: Select) -> Result<Option<StateChange>, Status> {
        if view["objects"].get(plugin).is_none() { return Ok(None); }
        let bytes = namespace.publication(selection).map_err(publication_failed)?;
        if bytes.is_empty() { return Ok(None); }
        let mut frame = StateChange::decode(bytes.as_slice()).map_err(|_| Status::data_loss("invalid mounted state frame"))?;
        if frame.plugin_id != plugin || Some(frame.catalog_hash.as_str()) != view["source_catalog_hash"].as_str()
            || Some(frame.schema_hash.as_str()) != view["publication_schema_hashes"][plugin].as_str() {
            return Err(Status::failed_precondition("publication differs from pinned view"));
        }
        if frame.change_type == ChangeType::SchemaMigration as i32 {
            // The mount checked its typed declaration against the same active
            // sealed pin on both sides of this observation.
            frame.new_value = Some(json_to_proto_value(&serde_json::to_value(mounted_schema(namespace, view, plugin)?).map_err(|_| Status::internal("mounted schema unavailable"))?));
        }
        Ok(Some(frame))
    }
}

const DESKTOP_STATE: &str = op_plugins::state_plugins::browser_desktop::PLUGIN_NAME;

/// The plugin whose sealed schema carries the chat picker surface
/// (`threetched`'s `ui_surfaces`). Its schema frame goes first in a
/// subscription's initial pass so the picker loads at the start of the
/// session; every other plugin follows in view order.
const PICKER_PLUGIN: &str = "threetched";

fn admit_ui_call(plugin: &str, method: &str, mounted: bool) -> Result<(), Status> {
    if plugin == DESKTOP_STATE && (!mounted || method != "set_mode") {
        return Err(Status::permission_denied("desktop settings require a mounted browser"));
    }
    if op_plugins::state_plugins::elevation::private_approval_method(plugin, method) && !mounted {
        return Err(Status::permission_denied("task approval requires a mounted browser"));
    }
    if crate::ui_decision::is_decision(plugin, method) && !mounted {
        return Err(Status::permission_denied("a proposal decision requires the live browser connection"));
    }
    Ok(())
}

/// The trusted shell's own origin, as the browser reports it. This checks
/// the request's channel, never who the human is.
fn same_origin(extensions: &tonic::Extensions, metadata: &tonic::metadata::MetadataMap) -> bool {
    let Some(pin) = extensions.get::<crate::container_ui::WorkspaceOrigin>() else { return false };
    let single = |name: &str| {
        let mut values = metadata.get_all(name).iter();
        let first = values.next().map(|value| value.as_bytes().to_vec());
        if values.next().is_some() { None } else { first }
    };
    single("origin").is_some_and(|origin| pin.matches_origin(&origin))
        && single("sec-fetch-site").as_deref() == Some(b"same-origin".as_slice())
}

/// The shell asks for its confirmations with exactly this selection.
pub(crate) const CONFIRMATIONS_TAG: &str = "ui.confirmations";

fn confirmations_selection(req: &SubscribeRequest, mounted: bool) -> Result<bool, Status> {
    if !req.tags.iter().any(|tag| tag == CONFIRMATIONS_TAG) {
        return Ok(false);
    }
    if !mounted || req.tags.len() != 1 || req.plugin_ids != [crate::ui_decision::PLUGIN]
        || !req.path_patterns.is_empty()
    {
        return Err(Status::permission_denied("confirmations require an exclusive mounted subscription"));
    }
    Ok(true)
}

fn private_desktop_selection(req: &SubscribeRequest, mounted: bool) -> Result<bool, Status> {
    if !req.plugin_ids.iter().any(|id| id == DESKTOP_STATE) {
        return Ok(false);
    }
    if !mounted || req.plugin_ids.len() != 1 {
        return Err(Status::permission_denied("desktop state requires an exclusive mounted subscription"));
    }
    Ok(true)
}

#[test]
fn a_decision_and_its_confirmations_need_the_live_mounted_browser() {
    assert!(admit_ui_call("elevation", "authorize_task", false).is_err());
    assert!(admit_ui_call("elevation", "authorize_task", true).is_ok());
    for method in ["inspect_grants", "change_grant"] {
        assert!(admit_ui_call("elevation", method, false).is_err());
        assert!(admit_ui_call("elevation", method, true).is_ok());
    }
    assert!(admit_ui_call("elevation", "list_protected_actions", false).is_ok());
    let decide = crate::ui_decision::DECIDE;
    assert!(admit_ui_call(crate::ui_decision::PLUGIN, decide, false).is_err());
    assert!(admit_ui_call(crate::ui_decision::PLUGIN, decide, true).is_ok());
    let mut req = SubscribeRequest::default();
    assert!(!confirmations_selection(&req, true).unwrap());
    req.tags.push(CONFIRMATIONS_TAG.into());
    // Not exclusive, not mounted, or mixed with another plugin or pattern.
    assert!(confirmations_selection(&req, true).is_err());
    req.plugin_ids.push(crate::ui_decision::PLUGIN.into());
    assert!(confirmations_selection(&req, false).is_err());
    assert!(confirmations_selection(&req, true).unwrap());
    req.path_patterns.push("*".into());
    assert!(confirmations_selection(&req, true).is_err());
    req.path_patterns.clear();
    req.plugin_ids.push("chat_sdk".into());
    assert!(confirmations_selection(&req, true).is_err());
}

#[test]
fn only_the_pinned_origin_reports_a_same_origin_decision() {
    let origin = crate::container_ui::WorkspaceOrigin::parse("https://guest.example:8443").unwrap();
    let request = |headers: &[(&'static str, &'static str)], pinned: bool| {
        let mut extensions = tonic::Extensions::new();
        if pinned { extensions.insert(origin.clone()); }
        let mut metadata = tonic::metadata::MetadataMap::new();
        for (name, value) in headers { metadata.append(*name, value.parse().unwrap()); }
        same_origin(&extensions, &metadata)
    };
    let good = [("origin", "https://guest.example:8443"), ("sec-fetch-site", "same-origin")];
    assert!(request(&good, true));
    assert!(!request(&good, false));
    assert!(!request(&[("origin", "https://guest.example:8443")], true));
    assert!(!request(&[("origin", "https://foreign.example"), ("sec-fetch-site", "same-origin")], true));
    assert!(!request(&[("origin", "https://guest.example:8443"), ("sec-fetch-site", "cross-site")], true));
    assert!(!request(&[("origin", "https://guest.example:8443"), ("origin", "https://guest.example:8443"),
        ("sec-fetch-site", "same-origin")], true));
}

#[test]
fn settings_require_the_mounted_browser_and_open_is_not_an_ordinary_method() {
    assert!(admit_ui_call(DESKTOP_STATE, "set_mode", false).is_err());
    assert!(admit_ui_call(DESKTOP_STATE, "set_mode", true).is_ok());
    assert!(admit_ui_call(DESKTOP_STATE, "open", true).is_err());
    assert!(admit_ui_call("chat_sdk", "turn", false).is_ok());
}

#[test]
fn desktop_subscription_is_not_a_wildcard_or_loopback_audience() {
    let mut req = SubscribeRequest::default();
    assert!(!private_desktop_selection(&req, true).unwrap());
    req.plugin_ids.push(DESKTOP_STATE.into());
    assert!(private_desktop_selection(&req, false).is_err());
    assert!(private_desktop_selection(&req, true).unwrap());
    req.plugin_ids.push("chat_sdk".into());
    assert!(private_desktop_selection(&req, true).is_err());
    req.plugin_ids[1] = DESKTOP_STATE.into();
    assert!(private_desktop_selection(&req, true).is_err());
}

impl PinnedUi {
    async fn subscribe_public(&self) -> Result<Value, Status> {
        self.on_mount(|ns| {
            ns.publication(Select::Subscribe).map_err(publication_failed)?;
            ns.view().map_err(read_failed)
        }).await
    }

    async fn subscribe_desktop(&self) -> Result<Value, Status> {
        self.on_mount(|ns| {
            let pins: PluginPins = serde_json::from_slice(
                &ns.publication(Select::SubscribeDesktop).map_err(publication_failed)?,
            ).map_err(|_| Status::data_loss("invalid private publication pin"))?;
            let mut view = ns.call_view().map_err(read_failed)?;
            let objects = view["objects"].as_object_mut().ok_or_else(|| Status::unavailable("mounted catalog absent"))?;
            if pins.len() != 1 || !pins.contains_key(DESKTOP_STATE) || !objects.contains_key(DESKTOP_STATE) {
                return Err(Status::permission_denied("private publication outside pinned view"));
            }
            objects.retain(|p, _| p == DESKTOP_STATE);
            view["publication_schema_hashes"] = serde_json::to_value(pins)
                .map_err(|_| Status::internal("private publication pin unavailable"))?;
            Ok(view)
        }).await
    }

    async fn subscribe_confirmations(&self, browser: crate::tls_door::MountedBrowser) -> Result<Value, Status> {
        self.on_mount(move |ns| {
            let selection = ns.confirmations(&browser).map_err(publication_failed)?;
            let pins: PluginPins = serde_json::from_slice(
                &ns.publication(selection).map_err(publication_failed)?,
            ).map_err(|_| Status::data_loss("invalid private publication pin"))?;
            let plugin = crate::ui_decision::PLUGIN;
            let mut view = ns.call_view().map_err(read_failed)?;
            let objects = view["objects"].as_object_mut().ok_or_else(|| Status::unavailable("mounted catalog absent"))?;
            if pins.len() != 1 || !pins.contains_key(plugin) || !objects.contains_key(plugin) {
                return Err(Status::permission_denied("private publication outside pinned view"));
            }
            objects.retain(|p, _| p == plugin);
            view["publication_schema_hashes"] = serde_json::to_value(pins)
                .map_err(|_| Status::internal("private publication pin unavailable"))?;
            Ok(view)
        }).await
    }

    async fn notices(&self) -> Result<Vec<String>, Status> {
        self.on_mount(|ns| {
            let pins: PluginPins = serde_json::from_slice(&ns.publication(Select::Next).map_err(publication_failed)?)
                .map_err(|_| Status::data_loss("invalid mounted commit list"))?;
            Ok(pins.into_keys().collect())
        }).await
    }

    async fn ready(&self) -> Result<bool, Status> {
        let permit = self.service.wait_permits.clone().try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("publication wait lanes occupied"))?;
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            root.wait_publication().map_err(publication_failed)
        }).await.map_err(|_| Status::internal("mounted readiness worker failed"))?
    }

    async fn frame(&self, view: Arc<Value>, p: String, req: Select) -> Result<Option<StateChange>, Status> {
        self.on_mount(move |ns| UiService::mounted_frame(ns, &view, &p, req)).await
    }

    async fn capacity<'a, T: Send>(&self, tx: &'a mpsc::Sender<T>) -> Result<mpsc::Permit<'a,T>,Status> {
        loop {
            if let Ok(result) = tokio::time::timeout(HEARTBEAT, tx.reserve()).await {
                return result.map_err(|_| Status::cancelled("stream closed"));
            }
            self.verify().await?;
        }
    }

    async fn send_changes(&self, view: &Arc<Value>, chunks: &mpsc::Sender<ChatChunk>, seen: &mut std::collections::HashMap<String,u64>) -> Result<(), Status> {
        for plugin in self.notices().await? {
            let slot = self.capacity(chunks).await?;
            if let Some(frame) = self.frame(view.clone(), plugin.clone(), Select::Current(plugin)).await? {
                if seen.get(&frame.plugin_id).is_some_and(|generation| *generation >= frame.state_generation) { continue; }
                seen.insert(frame.plugin_id.clone(), frame.state_generation);
                slot.send(ChatChunk::Plain(state_chunk(&frame)));
            }
        }
        Ok(())
    }

    async fn forward(self, req: SubscribeRequest, view: Arc<Value>, tx: mpsc::Sender<Result<StateChange, Status>>) -> Result<(), Status> {
        let mut generations = std::collections::HashMap::<String,u64>::new();
        let mut initial = true;
        let _end = EndPublication(self.root.clone());
        loop {
            let plugins = if initial {
                let mut plugins = view_plugins(&view)?;
                // Picker first, once, at the start of the session; the rest
                // of the catalog follows in view order. Chat turns after this
                // do not re-request the picker surface.
                plugins.sort_by_key(|plugin| plugin != PICKER_PLUGIN);
                plugins
            } else {
                let pending = tokio::select! {
                    _ = tx.closed() => return Ok(()),
                    ready = self.ready() => ready?,
                };
                if !pending {
                    let slot = self.capacity(&tx).await?;
                    self.verify().await?;
                    slot.send(Ok(StateChange { frame_kind:StateFrameKind::Heartbeat as i32, catalog_hash:view["source_catalog_hash"].as_str().unwrap_or_default().into(), ..Default::default() }));
                    continue;
                }
                self.notices().await?
            };
            for plugin in plugins {
                if !req.plugin_ids.is_empty() && !req.plugin_ids.contains(&plugin) { continue; }
                for selection in [
                    if !initial { Some(Select::Current(plugin.clone())) } else { req.include_initial_state.then(|| Select::Initial(plugin.clone())) },
                    (initial && req.include_schema).then(|| Select::Schema(plugin.clone())),
                ].into_iter().flatten() {
                    // Re-read and authorize *after* waiting for the client.
                    let slot = self.capacity(&tx).await?;
                    if let Some(frame) = self.frame(view.clone(), plugin.clone(), selection).await? {
                        if frame.change_type != ChangeType::SchemaMigration as i32 {
                            if generations.get(&plugin).is_some_and(|seen| *seen >= frame.state_generation) { continue; }
                            generations.insert(plugin.clone(),frame.state_generation);
                        }
                        if crate::service::state_matches(&req,&frame) { slot.send(Ok(frame)); }
                    }
                }
            }
            initial = false;
        }
    }
}

#[async_trait::async_trait]
impl StateSync for UiService {
    type SubscribeStream = ReceiverStream<Result<StateChange, Status>>;

    async fn subscribe(
        &self,
        request: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let browser = request.extensions().get::<crate::tls_door::MountedBrowser>().cloned();
        let mounted = browser.is_some();
        let mut req = request.into_inner();
        let desktop = private_desktop_selection(&req, mounted)?;
        let confirmations = confirmations_selection(&req, mounted)?;
        let pinned = self.pin().await?;
        // Subscribe before reading so no commit falls between the two.
        let view = Arc::new(if desktop {
            pinned.subscribe_desktop().await?
        } else if let (true, Some(browser)) = (confirmations, browser) {
            // The tag selects the stream; frames carry no tag to match.
            req.tags.clear();
            pinned.subscribe_confirmations(browser).await?
        } else {
            pinned.subscribe_public().await?
        });
        let (tx, rx) = mpsc::channel(128);
        tokio::spawn(async move {
            if let Err(status) = pinned.forward(req, view, tx.clone()).await {
                let _ = tx.send(Err(status)).await;
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn mutate(
        &self,
        _request: Request<MutateRequest>,
    ) -> Result<Response<MutateResponse>, Status> {
        Err(not_served())
    }

    async fn get_state(
        &self,
        _request: Request<GetStateRequest>,
    ) -> Result<Response<GetStateResponse>, Status> {
        Err(not_served())
    }

    async fn batch_mutate(
        &self,
        _request: Request<BatchMutateRequest>,
    ) -> Result<Response<BatchMutateResponse>, Status> {
        Err(not_served())
    }
}

/// Submit one selection through the bound FUSE mount.
async fn exchange_selection(
    service: UiService,
    headers: axum::http::HeaderMap,
    axum::Json(body): axum::Json<Value>,
) -> (axum::http::StatusCode, axum::Json<Value>) {
    use axum::http::StatusCode;
    let mut request = Request::new(());
    *request.metadata_mut() = tonic::metadata::MetadataMap::from_headers(headers);
    let error = |status, message: &str| (status, axum::Json(json!({ "error": message })));
    if let Err(status) = refuse_identity(request) {
        return error(StatusCode::UNAUTHORIZED, status.message());
    }
    let Some(fields) = body.as_object() else {
        return error(StatusCode::BAD_REQUEST, "selection must be an object");
    };
    let calls = crate::exchange_point::selection_calls(fields);
    let [(plugin, method, arguments)] = calls.as_slice() else {
        return error(
            StatusCode::BAD_REQUEST,
            "submit one mode or model selection",
        );
    };
    let response = service
        .call_method(Request::new(CallMethodRequest {
            plugin_id: (*plugin).into(),
            method_name: (*method).into(),
            arguments: vec![json_to_proto_value(arguments)],
            ..Default::default()
        }))
        .await;
    match response {
        Ok(response) => {
            let operation_id = response
                .metadata()
                .get("x-opdbus-operation-id")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let receipt = response.into_inner();
            let status = if receipt.success {
                StatusCode::OK
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            (
                status,
                axum::Json(json!({
                    "success": receipt.success,
                    "result": receipt.result.as_ref().map(proto_value_to_json),
                    "event_id": receipt.event_id,
                    "event_hash": receipt.event_hash,
                    "operation_id": operation_id,
                })),
            )
        }
        Err(status) => {
            let code = match status.code() {
                tonic::Code::InvalidArgument => StatusCode::BAD_REQUEST,
                tonic::Code::PermissionDenied => StatusCode::FORBIDDEN,
                tonic::Code::NotFound => StatusCode::NOT_FOUND,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            error(code, status.message())
        }
    }
}

/// A running call's live view and cancel flag (`call_mounted`).
enum MountedCall {
    Streaming(LiveCall),
    Tls(crate::tls_door::MountedBrowser),
    Decision(crate::tls_door::MountedBrowser),
}

struct LiveCall {
    progress: mpsc::Sender<Vec<u8>>,
    cancel: Arc<AtomicBool>,
}

/// Asks the running call to stop when the turn's stream ends before the call
/// returned: the browser went away (spec `zeroclaw-gateway-chat` D2.5).
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// The desktop producer shares the chat response but has its own cancellation.
struct DesktopChunks {
    sender: mpsc::Sender<ChatChunk>,
    retired: tokio::sync::watch::Sender<bool>,
}

impl DesktopChunks {
    fn new(sender: mpsc::Sender<ChatChunk>) -> Self {
        Self { sender, retired: tokio::sync::watch::Sender::new(false) }
    }

    async fn closed(&self) {
        let mut retired = self.retired.subscribe();
        tokio::select! {
            _ = self.sender.closed() => {}
            _ = retired.wait_for(|value| *value) => {}
        }
    }

    async fn send(&self, value: Value, fence: Option<DesktopFence>) -> Result<(), ()> {
        let chunk = ChatChunk::Desktop { value, fence, retired: self.retired.clone() };
        tokio::select! {
            biased;
            _ = self.closed() => Err(()),
            sent = self.sender.send(chunk) => sent.map_err(|_| ()),
        }
    }

    async fn send_status(&self, value: Value) -> Result<(), ()> {
        tokio::time::timeout(std::time::Duration::from_secs(30), self.send(value, None))
            .await.map_err(|_| ())?
    }

    async fn send_record(&self, value: Value, guard: &Arc<DesktopGuard>, revision: u64,
        disconnected: Value) -> Result<(), ()> {
        self.send(value, Some(DesktopFence { guard: Arc::downgrade(guard), revision, disconnected })).await
    }
}

struct DesktopFence {
    guard: Weak<DesktopGuard>,
    revision: u64,
    disconnected: Value,
}

impl DesktopFence {
    async fn current(&self) -> bool {
        let Some(guard) = self.guard.upgrade() else { return false };
        let status = tokio::time::timeout(std::time::Duration::from_secs(1),
            tokio::task::spawn_blocking(move || guard.status()),
        ).await;
        matches!(status, Ok(Ok(Ok(current))) if self.guard.strong_count() > 0
            && current.revision == self.revision
            && matches!(current.phase, DesktopPhase::ActiveView | DesktopPhase::ActiveControl))
    }
}

enum ChatChunk {
    Plain(Value),
    Desktop { value: Value, fence: Option<DesktopFence>, retired: tokio::sync::watch::Sender<bool> },
}

impl ChatChunk {
    async fn event(self) -> Option<String> {
        match self {
            Self::Plain(value) => Some(format!("data: {value}\n\n")),
            Self::Desktop { value, fence, retired } => {
                if *retired.borrow() { return None; }
                let event = format!("data: {value}\n\n");
                if let Some(fence) = fence && !fence.current().await {
                    // Replace the first withheld record at its exact wire position. Discard
                    // later desktop records and keep forwarding the model's response.
                    retired.send_replace(true);
                    return Some(format!("data: {}\n\n", fence.disconnected));
                }
                Some(event)
            }
        }
    }
}

/// The AI SDK chat on this container's door (`DefaultChatTransport`). The
/// browser sends `{ id, messages, mode, options }`; the turn is one sealed
/// `chat_sdk.Turn` call through this container's mount with the chat id, the
/// mode, the turn's options and the text of the last user message. ZeroClaw's
/// session holds the conversation, so earlier messages are not sent. A turn
/// may run for hours, so a comment line keeps the stream alive while it is
/// silent (a closed stream stops the turn). The answer streams as the
/// AI SDK UI message stream; a refusal or an unconfirmed outcome is an
/// `error` chunk and is never retried here.
async fn chat_turn(
    service: UiService,
    mounted: Option<axum::extract::Extension<crate::tls_door::MountedBrowser>>,
    headers: axum::http::HeaderMap,
    axum::Json(body): axum::Json<Value>,
) -> axum::response::Response {
    use axum::http::{HeaderName, StatusCode, header};
    use axum::response::IntoResponse;
    use tokio_stream::StreamExt;
    let browser = mounted.map(|axum::extract::Extension(browser)| browser);
    let mut request = Request::new(());
    *request.metadata_mut() = tonic::metadata::MetadataMap::from_headers(headers.clone());
    if let Err(status) = refuse_identity(request) {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": status.message() })),
        )
            .into_response();
    }
    // An action tab from a live desktop turn answers on the same URL.
    if body.get("action").is_some() {
        return desktop_turn::action_turn(browser, headers, body).await;
    }
    let desktop = body["desktop"] == true;
    let turn = body["id"].as_str().unwrap_or_default().to_owned();
    // The older drawer supplied a synthetic six-hour model prompt for its
    // background attachment. Keep already loaded drawers working on upgrade.
    let attachment_only = desktop && (body.get("messages").is_none()
        || (body["messages"].as_array().is_some_and(|messages| messages.len() == 1)
            && body["messages"][0]["role"] == "user"
            && body["messages"][0]["parts"] == json!([{ "type": "text", "text": "Show my desktop." }])
            && body["mode"] == "ui_render"
            && body["options"] == json!({ "keep_memory": false, "semantic_search": false, "max_seconds": 21600 })));
    let receiver = if attachment_only {
        let Some(browser) = browser else {
            return (StatusCode::FORBIDDEN, "desktop requires the mounted browser connection").into_response();
        };
        if uuid::Uuid::parse_str(&turn).is_err() {
            return (StatusCode::BAD_REQUEST, "invalid desktop turn id").into_response();
        }
        // bind_desktop verifies this browser's own mount. No model or public
        // subscription is involved, and the final tab ends the response.
        let native_screen = body["screen"] == true;
        let (sender, receiver) = mpsc::channel(if native_screen { 16 } else { 64 });
        let chunks = DesktopChunks::new(sender);
        tokio::spawn(async move {
            if chunks.send_status(json!({ "type": "start" })).await.is_ok() {
                let _ = desktop_turn::attach(turn, browser, chunks, None, native_screen).await;
            }
        });
        receiver
    } else {
        let arguments = match turn_arguments(&body) {
            Ok(arguments) => arguments,
            Err(error) => return (StatusCode::BAD_REQUEST, axum::Json(json!({ "error": error }))).into_response(),
        };
        let pinned = match service.pin().await {
            Ok(pinned) => pinned,
            Err(status) => return http_json(Err(status)),
        };
        let (chunks, receiver) = mpsc::channel(64);
        tokio::spawn(async move {
            if let Err(status) = render_turn(pinned, arguments, chunks.clone(), turn, browser, desktop).await {
                let _ = chunks.send(ChatChunk::Plain(json!({ "type": "error", "errorText": status.message() }))).await;
            }
        });
        receiver
    };
    let events = futures::stream::unfold(receiver, |mut receiver| async move {
        loop {
            let event = tokio::select! {
                chunk = receiver.recv() => match chunk?.event().await {
                    Some(event) => event,
                    None => continue,
                },
                () = tokio::time::sleep(STREAM_KEEPALIVE) => ": keepalive\n\n".to_owned(),
            };
            return Some((Ok::<_, std::convert::Infallible>(event), receiver));
        }
    })
    .chain(tokio_stream::once(Ok("data: [DONE]\n\n".to_owned())));
    (
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
            (
                HeaderName::from_static("x-vercel-ai-ui-message-stream"),
                "v1",
            ),
            (HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        axum::body::Body::from_stream(events),
    )
        .into_response()
}

/// How often a silent chat stream carries a comment line, well inside the
/// idle limits of the proxies in front of the door.
const STREAM_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(20);

/// Refuse caller identity metadata on a plain HTTP handler.
pub(crate) fn refuse_identity_for(headers: &axum::http::HeaderMap) -> Result<(), Status> {
    http_identity_refused(headers)
}

/// The empty SSE answer a closed desktop stream is acknowledged with.
pub(crate) fn done_stream() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        "data: [DONE]\n\n",
    )
        .into_response()
}

/// `chat_sdk.Turn` arguments from an AI SDK chat request: the chat `id`, the
/// selected `mode`, the turn `options` and the text of the last user message.
/// The mount checks them against the sealed input schema.
fn turn_arguments(body: &Value) -> Result<Value, &'static str> {
    let chat_id = body["id"].as_str().ok_or("the request has no chat id")?;
    let mode = body
        .get("mode")
        .filter(|mode| !mode.is_null())
        .ok_or("the request has no chat mode")?;
    let message = body["messages"]
        .as_array()
        .and_then(|messages| {
            messages
                .iter()
                .rev()
                .find(|message| message["role"] == "user")
        })
        .ok_or("the request has no user message")?;
    let text = message["parts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|part| part["type"] == "text")
        .filter_map(|part| part["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if text.trim().is_empty() {
        return Err("the last user message has no text");
    }
    let mut arguments = json!({ "chat_id": chat_id, "mode": mode, "message": text });
    // The turn options of `chat_sdk.TurnInput`; an absent one keeps its default.
    match body.get("options") {
        None | Some(Value::Null) => {}
        Some(Value::Object(options)) => {
            for (name, value) in options {
                let valid = match name.as_str() {
                    "semantic_search" | "keep_memory" => value.is_boolean(),
                    "max_seconds" => value.is_u64(),
                    _ => false,
                };
                if !valid {
                    return Err("the request has an unknown or invalid turn option");
                }
                arguments[name] = value.clone();
            }
        }
        Some(_) => return Err("the request's turn options are not an object"),
    }
    if let Some(context) = body.get("render_context") {
        if mode != "ui_render" || arguments["keep_memory"] == false || !context.is_object() {
            return Err("canvas history requires retained UI Render context");
        }
        arguments["render_context"] = context.clone();
    }
    Ok(arguments)
}

#[test]
fn turn_options_pass_through_and_nothing_else_does() {
    let body = |options: Value| {
        json!({
            "id": "6f1c2c4e-0a6b-4d8e-9b1f-2a3c4d5e6f70",
            "mode": "project",
            "messages": [{ "role": "user", "parts": [{ "type": "text", "text": "hi" }] }],
            "options": options,
        })
    };
    let plain = turn_arguments(&body(Value::Null)).unwrap();
    assert!(plain.get("keep_memory").is_none());
    let set = turn_arguments(&body(json!({
        "semantic_search": true,
        "keep_memory": true,
        "max_seconds": 21600,
    })))
    .unwrap();
    assert_eq!(set["semantic_search"], true);
    assert_eq!(set["keep_memory"], true);
    assert_eq!(set["max_seconds"], 21600);
    assert!(turn_arguments(&body(json!({ "agent": "x" }))).is_err());
    assert!(turn_arguments(&body(json!({ "keep_memory": "yes" }))).is_err());
    assert!(turn_arguments(&body(json!({ "max_seconds": -1 }))).is_err());
    assert!(turn_arguments(&body(json!(["keep_memory"]))).is_err());
}

/// How a turn ended, as its receipt records it.
struct Ending {
    status: TurnStatus,
    text: String,
    metadata: Value,
    /// The final validated canvas authored by chat.
    view: Option<Value>,
}

/// The turn's end from its `chat_sdk.Turn` receipt, or the error the browser
/// is shown. Receipt numbers arrive as JSON floats.
fn turn_ending(
    response: Result<(CallMethodResponse, Option<String>), Status>,
) -> Result<Ending, String> {
    let receipt = match response {
        Ok((receipt, _)) => receipt,
        Err(status) => return Err(status.message().to_owned()),
    };
    if !receipt.success {
        return Err(match receipt.error {
            Some(refusal) => format!("The chat turn was refused: {}", refusal.message),
            // Neither success nor refusal: the turn may have run.
            None => "The reply could not be confirmed. Check the receipt before sending again."
                .to_owned(),
        });
    }
    let result = receipt
        .result
        .as_ref()
        .map(proto_value_to_json)
        .unwrap_or(Value::Null);
    let result = result.get("result").cloned().unwrap_or(result);
    let status = serde_json::from_value::<TurnStatus>(result["status"].clone())
        .map_err(|_| "The chat turn returned no answer.".to_owned())?;
    let count = |field: &str| result[field].as_f64().map_or(0, |count| count as u64);
    Ok(Ending {
        status,
        text: result["text"].as_str().unwrap_or_default().to_owned(),
        metadata: json!({
            "model": result["model"],
            "provider": result["provider"],
            "input_tokens": count("input_tokens"),
            "output_tokens": count("output_tokens"),
            "status": result["status"],
            "tracked": result.get("tracked").cloned().unwrap_or_else(|| json!([])),
        }),
        view: result.get("view").filter(|view| view.is_object()).cloned(),
    })
}

/// The chat turn as one ordered AI SDK UI message stream: `start`; then, as
/// the turn's live view grows, its parts, with the answer text through the
/// fenced-spec transform (spec lines are taken out of the prose), and this
/// container's committed SHM plugin state as `data-state` frames (re-read
/// from the mount, as `Subscribe` does). The final flat spec replaces any
/// partial drawing, including after repair. Receipts stay in metadata.
/// When the browser goes away first, the call is asked to stop.
async fn render_turn(
    pinned: PinnedUi,
    arguments: Value,
    chunks: mpsc::Sender<ChatChunk>,
    turn: String,
    browser: Option<crate::tls_door::MountedBrowser>,
    desktop: bool,
) -> Result<(), Status> {
    use op_plugins::state_plugins::chat_sdk;
    // The operation may outlive its caller. Do not let its reference to the
    // pinned mount keep a disconnected browser's publication cursor alive.
    let _publication = EndPublication(pinned.root.clone());
    let view = Arc::new(pinned.subscribe_public().await?);
    pinned.send(&chunks, ChatChunk::Plain(json!({ "type": "start" }))).await?;
    // The desktop travels in this body too: its tabs are data parts, and the
    // body stays open until the attachment ends.
    let (mut admitted, desktop) = match browser.filter(|_| desktop) {
        Some(browser) => {
            let (signal, admitted) = tokio::sync::oneshot::channel();
            (Some(admitted), Some(desktop_turn::attach(turn, browser, DesktopChunks::new(chunks.clone()), Some(signal), false)))
        }
        None => (None, None),
    };
    // The desktop open and this chat turn both take the single root execution
    // mutex. Dispatch the turn only after the desktop reaches Prepare (or
    // fails terminally), so the desktop can never be cancelled behind a
    // long-running chat turn. The body keeps both: the desktop tabs are parts
    // of this same stream.
    if let Some(admitted) = admitted.as_mut() {
        tokio::select! {
            biased;
            _ = chunks.closed() => return Err(Status::cancelled("browser disconnected")),
            _ = admitted => {}
        }
    }
    let ready = pinned.ready();
    tokio::pin!(ready);
    let (progress, mut updates) = mpsc::channel::<Vec<u8>>(1);
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(cancel.clone());
    let mut call = {
        let pinned = pinned.clone();
        let live = LiveCall { progress, cancel };
        tokio::spawn(async move {
            pinned.on_mount(move |root| {
                UiService::call_mounted(
                    root,
                    chat_sdk::PLUGIN_NAME.into(),
                    chat_sdk::TURN_METHOD.into(),
                    arguments,
                    Vec::new(),
                    Some(MountedCall::Streaming(live)),
                )
            }).await
        })
    };
    let mut live = LiveTurn::default();
    let mut generations = std::collections::HashMap::new();
    let response = loop {
        tokio::select! {
            // The browser went away; dropping `_cancel` asks the call to stop.
            _ = chunks.closed() => return Err(Status::cancelled("browser disconnected")),
            Some(bytes) = updates.recv() => {
                for chunk in live.progress(&bytes) { pinned.send(&chunks, ChatChunk::Plain(chunk)).await?; }
            }
            result = &mut ready => {
                if result? { pinned.send_changes(&view, &chunks, &mut generations).await?; }
                else { pinned.verify().await?; }
                ready.set(pinned.ready());
            }
            joined = &mut call => {
                break joined.unwrap_or_else(|_| Err(Status::internal("chat turn worker failed")));
            }
        }
    };
    // A receipt and its commit can be ready together. Deliver what was pending
    // at completion before reporting success, not an unbounded tail of commits.
    pinned.send_changes(&view, &chunks, &mut generations).await?;
    while let Ok(bytes) = updates.try_recv() {
        for chunk in live.progress(&bytes) {
            pinned.send(&chunks, ChatChunk::Plain(chunk)).await?;
        }
    }
    pinned.verify().await?;
    for chunk in live.finish(turn_ending(response)) {
        pinned.send(&chunks, ChatChunk::Plain(chunk)).await?;
    }
    // The turn's own answer ended; the desktop attachment may keep the body
    // open past it, so await it instead of closing the stream over its tail.
    if let Some(desktop) = desktop {
        let _ = desktop.await;
    }
    Ok(())
}

/// One committed state frame as a UI chunk, in the browser feed's own shape.
fn state_chunk(frame: &StateChange) -> Value {
    json!({
        "type": "data-state",
        "transient": true,
        "data": {
            "plugin_id": frame.plugin_id,
            "object_path": frame.object_path,
            "change_type": frame.change_type,
            "value": frame.new_value.as_ref().map(proto_value_to_json),
            "schema_hash": frame.schema_hash,
            "catalog_hash": frame.catalog_hash,
            "state_generation": frame.state_generation.to_string(),
        }
    })
}

/// What the browser has been shown of the running turn.
#[derive(Default)]
struct LiveTurn {
    /// Parts of the live view taken so far: every part before `part`, and
    /// `tail` bytes of the delta at `part`, which may still grow.
    part: usize,
    tail: usize,
    /// The answer text shown so far, before the spec transform.
    raw: String,
    compiler: crate::ui_render_stream::RenderCompiler,
    text_id: u32,
    text_open: bool,
    reasoning_id: u32,
    reasoning_open: bool,
}

impl LiveTurn {
    /// The new parts of one progress document (`chat_stream::snapshot`).
    /// Parts are only appended, and only the last one grows.
    fn progress(&mut self, bytes: &[u8]) -> Vec<Value> {
        let mut out = Vec::new();
        // A read racing completion can return the receipt; only progress counts.
        let Ok(document) = serde_json::from_slice::<Value>(bytes) else {
            return out;
        };
        let Some(parts) = document["stream"]["parts"].as_array() else {
            return out;
        };
        for (index, part) in parts.iter().enumerate().skip(self.part) {
            let from = if index == self.part { self.tail } else { 0 };
            let taken = self.take(part, from, &mut out);
            if index + 1 == parts.len() {
                (self.part, self.tail) = match taken {
                    Some(length) => (index, length),
                    None => (index + 1, 0),
                };
            }
        }
        out
    }

    /// One part, from byte `from` of its delta. A text or reasoning delta
    /// returns its length, since it may still grow.
    fn take(&mut self, part: &Value, from: usize, out: &mut Vec<Value>) -> Option<usize> {
        match part["type"].as_str().unwrap_or_default() {
            "text-delta" => {
                let delta = part["delta"].as_str().unwrap_or_default();
                self.text(delta.get(from..).unwrap_or_default(), out);
                Some(delta.len())
            }
            "reasoning-delta" => {
                let delta = part["delta"].as_str().unwrap_or_default();
                if let Some(new) = delta.get(from..).filter(|new| !new.is_empty()) {
                    self.settle_text(out);
                    if !self.reasoning_open {
                        self.reasoning_id += 1;
                        self.reasoning_open = true;
                        out.push(json!({ "type": "reasoning-start", "id": format!("reasoning-{}", self.reasoning_id) }));
                    }
                    out.push(json!({
                        "type": "reasoning-delta",
                        "id": format!("reasoning-{}", self.reasoning_id),
                        "delta": new,
                    }));
                }
                Some(delta.len())
            }
            // A preview can land in the middle of a fenced line. Never flush the
            // compiler here: the remaining bytes must stay inside the fence.
            "data-spec" => {
                self.close_text(out);
                self.close_reasoning(out);
                out.push(part.clone());
                None
            }
            // The receipt says how the turn ended (finish).
            "finish" | "abort" | "error" => None,
            // A tool part: the model's text before the call is complete.
            _ => {
                self.settle_text(out);
                self.close_reasoning(out);
                out.push(part.clone());
                None
            }
        }
    }
    /// Raw model lines are not trusted. The running chat turn emits admitted
    /// data-spec parts alongside these prose deltas.
    fn text(&mut self, text: &str, out: &mut Vec<Value>) {
        if text.is_empty() {
            return;
        }
        self.close_reasoning(out);
        self.raw.push_str(text);
        let events = self.compiler.feed(text);
        self.emit(events, out);
    }

    fn emit(&mut self, events: Vec<crate::ui_render_stream::RenderEvent>, out: &mut Vec<Value>) {
        use crate::ui_render_stream::RenderEvent;
        for event in events {
            match event {
                RenderEvent::Text(text) => {
                    if !self.text_open {
                        self.text_id += 1;
                        self.text_open = true;
                        out.push(
                            json!({ "type": "text-start", "id": format!("text-{}", self.text_id) }),
                        );
                    }
                    out.push(json!({ "type": "text-delta", "id": format!("text-{}", self.text_id), "delta": text }));
                }
                RenderEvent::Patch(_) => self.close_text(out),
            }
        }
    }

    /// End the text so far, with any line the transform still holds.
    fn settle_text(&mut self, out: &mut Vec<Value>) {
        let events = self.compiler.flush();
        self.emit(events, out);
        self.close_text(out);
    }

    fn close_text(&mut self, out: &mut Vec<Value>) {
        if self.text_open {
            out.push(json!({ "type": "text-end", "id": format!("text-{}", self.text_id) }));
            self.text_open = false;
        }
    }

    fn close_reasoning(&mut self, out: &mut Vec<Value>) {
        if self.reasoning_open {
            out.push(json!({ "type": "reasoning-end", "id": format!("reasoning-{}", self.reasoning_id) }));
            self.reasoning_open = false;
        }
    }

    /// The rest of the answer the live view did not show (it is a prefix of
    /// the receipt's answer), the receipt's canvas, then how the turn ended.
    fn finish(mut self, ending: Result<Ending, String>) -> Vec<Value> {
        let mut out = Vec::new();
        let mut view = None;
        let last = match ending {
            Ok(mut ending) => match ending.status {
                TurnStatus::Complete | TurnStatus::Aborted => {
                    if let Some(rest) = ending.text.strip_prefix(self.raw.as_str()) {
                        self.text(rest, &mut out);
                    }
                    if ending.status == TurnStatus::Complete {
                        view = ending.view.take();
                        json!({ "type": "finish", "messageMetadata": ending.metadata })
                    } else {
                        json!({ "type": "abort" })
                    }
                }
                // JEV refused before the gateway. The reason is the answer text,
                // and the finish metadata distinguishes it from a gateway failure.
                TurnStatus::Refused => {
                    self.text(&ending.text, &mut out);
                    json!({ "type": "finish", "messageMetadata": ending.metadata })
                }
                TurnStatus::Error => json!({ "type": "error", "errorText": ending.text }),
            },
            Err(error) => json!({ "type": "error", "errorText": error }),
        };
        self.settle_text(&mut out);
        self.close_reasoning(&mut out);
        if let Some(spec) = view {
            out.push(json!({ "type": "data-spec", "data": { "type": "flat", "spec": spec } }));
        }
        out.push(last);
        out
    }
}

/// Every other gRPC path gets tonic's `UNIMPLEMENTED` fallback.
pub(crate) fn router(service: UiService) -> axum::Router {
    let web = tonic_web::GrpcWebLayer::new();
    let mount = mount_door::RemoteMountServer::new(mount_door::Door::default());
    let app = tonic::service::Routes::new(web.layer(StateSyncServer::with_interceptor(
        service.clone(),
        refuse_identity,
    )))
    .add_service(web.layer(PluginServiceServer::with_interceptor(
        service.clone(),
        refuse_identity,
    )))
    // The desktop's mount of this identity: native gRPC only, and only on a
    // connection that arrived through this container's own carrier.
    .add_service(mount.clone())
    .prepare()
    .into_axum_router();
    // tonic's router is axum 0.8; mount it as a plain service under axum 0.7.
    let catalog = service.clone();
    let plugins = service.clone();
    let schema = service.clone();
    let chat = service.clone();
    let routes = axum::Router::new()
        // The same attached door with a per-message decoder bound for the
        // duplex method only. Account for the bytes field's tag and length.
        .route_service(desktop_native::PATH, mount.max_decoding_message_size(4096 + 3))
        .route(
            crate::exchange_point::PATH,
            axum::routing::post(move |headers, body| {
                exchange_selection(service.clone(), headers, body)
            }),
        )
        .route(
            "/api/chat",
            axum::routing::post(move |mounted, headers, body| {
                chat_turn(chat.clone(), mounted, headers, body)
            }),
        )
        // Schema delivery for the browser, read from this container's mounted
        // sealed catalog (the same PluginSchema `GetSchema` returns). These
        // replace op-web's `/api/schema`, `/api/plugins`, `/api/plugin-schema/:id`.
        .route(
            "/api/schema",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                http_catalog(catalog.clone(), headers)
            }),
        )
        .route(
            "/api/plugins",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                http_plugins(plugins.clone(), headers)
            }),
        )
        .route(
            "/api/plugin-schema/:plugin_id",
            axum::routing::get(
                move |headers: axum::http::HeaderMap,
                      axum::extract::Path(plugin_id): axum::extract::Path<String>| {
                    http_plugin_schema(schema.clone(), headers, plugin_id)
                },
            ),
        )
        .fallback_service(app);
    // Admission only. Capture and frame encoding are later tasks.
    provider_socket::install(routes)
}

fn http_identity_refused(headers: &axum::http::HeaderMap) -> Result<(), Status> {
    if headers.keys().any(|name| identity_header(name.as_str())) {
        return Err(Status::unauthenticated(
            "the container is the identity; identity metadata is refused",
        ));
    }
    Ok(())
}

fn http_json(result: Result<Value, Status>) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    match result {
        Ok(value) => axum::Json(value).into_response(),
        Err(status) => {
            let code = match status.code() {
                tonic::Code::Unauthenticated => StatusCode::UNAUTHORIZED,
                tonic::Code::NotFound => StatusCode::NOT_FOUND,
                tonic::Code::FailedPrecondition => StatusCode::PRECONDITION_FAILED,
                tonic::Code::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            (code, axum::Json(json!({ "error": status.message() }))).into_response()
        }
    }
}

/// `GET /api/schema`: this container's mounted catalog view (plugin ids and
/// their sealed hashes), as sealed. No hand-built shape.
async fn http_catalog(
    service: UiService,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Err(status) = http_identity_refused(&headers) {
        return http_json(Err(status));
    }
    http_json(
        service
            .on_read(|namespace| namespace.view().map_err(read_failed))
            .await,
    )
}

/// `GET /api/plugins`: plugin ids present in the mounted catalog.
async fn http_plugins(
    service: UiService,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Err(status) = http_identity_refused(&headers) {
        return http_json(Err(status));
    }
    http_json(
        service
            .on_read(|namespace| {
                let view = namespace.view().map_err(read_failed)?;
                Ok(json!({ "plugins": view_plugins(&view)? }))
            })
            .await,
    )
}

/// `GET /api/plugin-schema/:id`: one sealed PluginSchema from the mount.
async fn http_plugin_schema(
    service: UiService,
    headers: axum::http::HeaderMap,
    plugin_id: String,
) -> axum::response::Response {
    if let Err(status) = http_identity_refused(&headers) {
        return http_json(Err(status));
    }
    http_json(
        service
            .on_read(move |namespace| {
                let view = namespace.view().map_err(read_failed)?;
                let schema = mounted_schema(namespace, &view, &plugin_id)?;
                serde_json::to_value(schema)
                    .map_err(|_| Status::internal("mounted schema is not serializable"))
            })
            .await,
    )
}

/// An asset read has no call file. Still require the same current local FUSE
/// view that an application operation would open, including after unmount.
async fn require_asset_mount(
    axum::extract::State(ui): axum::extract::State<UiService>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if let Err(status) = ui.on_read(|_| Ok(())).await {
        return http_json(Err(status));
    }
    next.run(request).await
}

async fn require_mount_identity(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if let Err(status) = http_identity_refused(request.headers()) {
        return http_json(Err(status));
    }
    if request.uri().path() == desktop_native::PATH {
        use axum::http::{Method, StatusCode, Version, header};
        use axum::response::IntoResponse;
        if request.version() != Version::HTTP_2 || request.method() != Method::POST
            || !matches!(request.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
                Some("application/grpc" | "application/grpc+proto"))
        {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        }
    }
    next.run(request).await
}

/// Claim each pushed connection through the same verified mount as its
/// notice. A remount invalidates both descriptors and requires a new subscription.
fn mounted_browser_carrier(
) -> Result<tokio::sync::mpsc::Receiver<Result<_3tched_fs::mounted::BrowserTls>>> {
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    // `Duplex` registers its descriptor with Tokio's reactor; the blocking
    // carrier thread must run inside the guest UI's runtime to construct it.
    let runtime = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("3tched-browser-carrier".to_owned())
        .spawn(move || {
            let _runtime = runtime.enter();
            while !sender.is_closed() {
                let opened = (|| {
                    let namespace = crate::container_ui::open_own_mount(std::path::Path::new(
                        crate::container_ui::UI_MOUNT,
                    ))?;
                    let control = namespace.open_browser_carrier()?;
                    Ok::<_, anyhow::Error>((namespace, control))
                })();
                let Ok((namespace, control)) = opened else {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    continue;
                };
                loop {
                    if sender.is_closed() || control.wait_push().is_err() {
                        break;
                    }
                    // A failed claim consumed the notice. Resubscribe so the
                    // host can announce whatever is still alive and queued.
                    let Ok(accepted) = namespace.accept_browser_tls() else {
                        std::thread::sleep(std::time::Duration::from_millis(15));
                        break;
                    };
                    if sender.blocking_send(Ok(accepted)).is_err() {
                        return;
                    }
                }
            }
        })
        .context("start mounted browser carrier owner")?;
    Ok(receiver)
}

/// Entrypoint for the packaged guest binary. No machine/runtime bootstrap.
pub async fn run_guest_ui() -> Result<()> {
    let addr = guest_address(crate::container_ui::setting("OP_UI_LISTEN")?.as_deref())?;
    let cert = crate::container_ui::setting("OP_UI_TLS_CERT_FILE")?
        .context("guest UI TLS certificate required")?;
    let key = crate::container_ui::setting("OP_UI_TLS_KEY_FILE")?
        .context("guest UI TLS key required")?;
    let tls = crate::tls_door::reloading_server_config(cert, key)?;
    let service = UiService::new(PathBuf::from(crate::container_ui::UI_MOUNT));
    let exit_mount = PathBuf::from(crate::container_ui::UI_MOUNT);
    let _ = std::thread::Builder::new().name("desktop-exit".into()).spawn(move || {
        let path = exit_mount.join("plugins/browser_desktop/operations/set_mode/call");
        let Ok(file) = std::fs::OpenOptions::new().read(true).write(true).open(path) else { return };
        let _ = crate::desktop_workspace::agent::watch_detached_exit(file);
    });
    let origin = crate::container_ui::WorkspaceOrigin::configured();
    let assets = crate::container_ui::assets(axum::Router::new(), origin.as_ref())?.route_layer(
        axum::middleware::from_fn_with_state(service.clone(), require_asset_mount),
    );
    {
        // A remount can invalidate the mounted namespace under a starting
        // door. Retry the read-only probe on the settled mount instead of
        // exiting into a systemd restart loop.
        let mut attempt = 0;
        loop {
            attempt += 1;
            let probe_result = async {
                let probe = service.pin().await?;
                let view = Arc::new(probe.subscribe_public().await?);
                let plugins = view_plugins(&view)?;
                ensure!(!plugins.is_empty(), "guest renderer has no matched sealed view");
                for plugin in plugins {
                    probe.frame(view.clone(), plugin.clone(), Select::Initial(plugin)).await?;
                }
                probe.verify().await?;
                Ok(())
            }
            .await;
            match probe_result {
                Ok(()) => break,
                Err(error) if attempt < 60 => {
                    tracing::warn!(%error, attempt, "guest UI mount probe failed; retrying");
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
    let mut app = router(service).merge(assets);
    if let Some(origin) = origin {
        app = app.layer(axum::Extension(origin));
    }
    let app = app.layer(axum::middleware::from_fn(require_mount_identity));
    let listener = tokio::net::TcpListener::bind(addr).await
        .with_context(|| format!("binding container UI door {addr}"))?;
    let carrier = mounted_browser_carrier()?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    crate::tls_door::serve_upgradeable_tcp_and_duplex_with_shutdown(
        listener,
        tls,
        app,
        carrier,
        async move {
            tokio::select! { _ = terminate.recv() => (), _ = tokio::signal::ctrl_c() => () }
        },
    )
    .await
}

#[cfg(test)]
#[path = "container_ui_door_tests.rs"]
mod tests;
