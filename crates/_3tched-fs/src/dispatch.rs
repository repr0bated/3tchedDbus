
use std::collections::HashMap;
use std::sync::LazyLock;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use zbus::Proxy;

use crate::model::{DuplexStreamDecl, MethodDecl, SideEffect};
use crate::namespace::ProjectionTarget;
use crate::store::ObjectStore;

/// The shared plugins bus (dbus-daemon). The bridge owns
/// `org.opdbus.v1.plugins` on it; containers reach the same socket through
/// their read-only bind of `/run/opdbus/bus`.
pub const DEFAULT_BUS_ADDRESS: &str = "unix:path=/run/opdbus/bus/plugins.sock";

pub(super) const DESKTOP_PLUGIN: &str = "browser_desktop";
pub(super) const DESKTOP_OPEN: &str = "open";

pub(super) fn desktop_open(plugin: &str, method: &str) -> bool {
    plugin == DESKTOP_PLUGIN && method == DESKTOP_OPEN
}

pub(super) const PLUGIN_BUS_NAME: &str = "org.opdbus.v1.plugins";
const PLUGIN_INTERFACE: &str = "org.opdbus.v1.PluginV1";
/// The bridge's caller bootstrap on the plugins bus: a bus connection binds
/// its unique name to one identity here first. The bridge derives that
/// identity from the sender's process (the pidfd the bus daemon recorded),
/// never from an argument.
pub(super) const CALLER_OBJECT_PATH: &str = "/org/opdbus/v1/caller";
pub(super) const CALLER_INTERFACE: &str = "org.opdbus.v1.CallerV1";
const NEGOTIATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// The longest method the bridge runs is a chat turn, which it ends at 15
/// minutes (`gateway_chat::TURN_TIMEOUT`). A render turn with tool calls runs
/// past 90s, so a shorter wait here turned finished turns into outcome-unknown.
/// One more minute covers the receipt after the bridge's own deadline.
const METHOD_RESPONSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(16 * 60);

#[derive(Debug, Serialize)]
pub struct CallReceipt {
    pub plugin_id: String,
    pub method: String,
    pub subid: String,
    pub required_capability: Option<String>,
    pub side_effect: SideEffect,
    pub idempotent: bool,
    pub result: Value,
}

/// Why a mounted call did not complete. Each stage maps to one errno so the
/// writer learns what failed from `close()`, and the full text goes to the
/// method's `error` file.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error("arguments are not a JSON value: {0}")]
    Json(String),
    #[error("arguments failed schema validation: {0}")]
    Arguments(String),
    #[error("caller binding refused: {0}")]
    Registration(String),
    #[error("call refused: {0}")]
    Refused(String),
    #[error("call unsupported: {0}")]
    Unsupported(String),
    #[error("dispatch failed: {0}")]
    Transport(String),
    #[error("local executor failed: {0}")]
    Executor(String),
    #[error("operation outcome is unknown; do not retry automatically: {0}")]
    OutcomeUnknown(String),
    #[error("operation contract unavailable: {0}")]
    Contract(String),
}

impl CallError {
    /// Correlation is retained even when the reply is lost. It never selects
    /// an identity or grants permission to the declared recovery operation.
    pub fn operation_id(&self) -> Option<&str> {
        let message = match self {
            Self::OutcomeUnknown(message) | Self::Unsupported(message) => message,
            _ => return None,
        };
        let id = message
            .split_once("operation_id=")?
            .1
            .split(|character: char| character == ';' || character.is_whitespace())
            .next()?;
        uuid::Uuid::parse_str(id).ok()?;
        Some(id)
    }

    pub fn stage(&self) -> &'static str {
        match self {
            Self::Json(_) => "parse",
            Self::Arguments(_) => "validate",
            Self::Registration(_) => "register",
            Self::Refused(_) => "call",
            Self::Unsupported(_) => "call",
            Self::Transport(_) => "transport",
            Self::Executor(_) => "executor",
            Self::OutcomeUnknown(_) => "outcome_unknown",
            Self::Contract(_) => "contract",
        }
    }

    pub fn errno(&self) -> i32 {
        match self {
            Self::Json(_) | Self::Arguments(_) => libc::EINVAL,
            Self::Registration(_) | Self::Refused(_) => libc::EACCES,
            Self::Unsupported(_) => libc::EOPNOTSUPP,
            Self::Transport(_) | Self::Executor(_) | Self::OutcomeUnknown(_) => libc::EIO,
            Self::Contract(_) => libc::EPROTO,
        }
    }
}

pub fn method_decl(
    store: &ObjectStore,
    target: &ProjectionTarget,
    plugin_id: &str,
    method_name: &str,
) -> Result<MethodDecl> {
    let object = match target {
        ProjectionTarget::View(id) => {
            let view = store.read_view(id)?;
            store.object_for_view(&view, plugin_id)?
        }
        ProjectionTarget::Workspace(id) => {
            let workspace = store.read_workspace(id)?;
            store.workspace_object(&workspace, plugin_id)?
        }
    };
    object
        .schema
        .methods
        .get(method_name)
        .cloned()
        .with_context(|| format!("method '{plugin_id}.{method_name}' is not schema-declared"))
}

/// Resolve one duplex byte-stream declaration from the same pinned object that
/// supplies method declarations.  A carrier never has an out-of-band schema.
pub fn duplex_stream_decl(
    store: &ObjectStore,
    target: &ProjectionTarget,
    plugin_id: &str,
    stream_name: &str,
) -> Result<DuplexStreamDecl> {
    let object = match target {
        ProjectionTarget::View(id) => {
            let view = store.read_view(id)?;
            store.object_for_view(&view, plugin_id)?
        }
        ProjectionTarget::Workspace(id) => {
            let workspace = store.read_workspace(id)?;
            store.workspace_object(&workspace, plugin_id)?
        }
    };
    object
        .schema
        .duplex_streams
        .get(stream_name)
        .cloned()
        .with_context(|| {
            format!("duplex stream '{plugin_id}.{stream_name}' is not schema-declared")
        })
}

pub fn validate_arguments(method: &MethodDecl, arguments: &Value) -> Result<(), CallError> {
    if method.returns.is_none() {
        return Err(CallError::Contract("missing_result_contract".into()));
    }
    op_state_store::method_receipt::validate_json_size(
        arguments,
        op_state_store::method_receipt::MAX_METHOD_ARGUMENT_BYTES,
    )
    .map_err(|error| CallError::Arguments(error.to_string()))?;
    jsonschema::Validator::new(&method.args)
        .map_err(|error| CallError::Arguments(format!("sealed argument schema: {error}")))?
        .validate(arguments)
        .map_err(|error| CallError::Arguments(error.to_string()))
}

pub async fn call(
    store: &ObjectStore,
    target: &ProjectionTarget,
    bus_address: &str,
    plugin_id: &str,
    method_name: &str,
    arguments: Value,
    confirm_side_effects: bool,
) -> Result<CallReceipt> {
    let method = method_decl(store, target, plugin_id, method_name)?;
    if method.side_effect != SideEffect::Read && !confirm_side_effects {
        bail!(
            "'{plugin_id}.{method_name}' is a {:?} operation; pass --confirm-side-effects",
            method.side_effect
        );
    }

    call_over_bus(bus_address, "", plugin_id, method_name, &method, arguments)
        .await
        .map_err(|error| anyhow::anyhow!("dispatch '{plugin_id}.{method_name}': {error}"))
}

/// Dispatch over the shared plugins bus. The connection first binds to this
/// identity's session, so no credential crosses it. An empty session calls the
/// no-argument container bootstrap; the bridge derives identity from the
/// sender's process and native Incus binding. A named session uses the
/// host-root-only bootstrap. Both run through the identity's own grants.
pub async fn call_over_bus(
    address: &str,
    session: &str,
    plugin_id: &str,
    method_name: &str,
    method: &MethodDecl,
    arguments: Value,
) -> Result<CallReceipt, CallError> {
    call_over_bus_live(address, session, plugin_id, method_name, method, arguments, None, None).await
}

/// What a running bus call has published so far, for the reader of its own
/// descriptor. The mount loop only copies `document`; the call's worker reads
/// it from the bridge on the call's own bus connection, and only once a
/// reader has asked, so a call nobody reads while it runs costs nothing.
#[derive(Default)]
pub struct LiveProgress {
    wanted: std::sync::atomic::AtomicBool,
    document: parking_lot::Mutex<Option<Vec<u8>>>,
}

impl LiveProgress {
    /// The latest published document, if any. Marks the call as read live.
    pub fn read(&self) -> Option<Vec<u8>> {
        self.wanted.store(true, std::sync::atomic::Ordering::Release);
        self.document.lock().clone()
    }
}

/// Interval between the worker's reads of a running call's progress.
const PROGRESS_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// `call_over_bus` under the descriptor's own operation id. With `live`, while
/// the method runs the worker asks the bridge, on this same bound connection,
/// what the operation has published (`PluginV1.ReadProgress`). The bridge
/// answers only the sender whose call is running, so the progress of a chat
/// turn reaches exactly the container that started it.
#[allow(clippy::too_many_arguments)]
pub async fn call_over_bus_live(
    address: &str,
    session: &str,
    plugin_id: &str,
    method_name: &str,
    method: &MethodDecl,
    arguments: Value,
    operation: Option<uuid::Uuid>,
    live: Option<&LiveProgress>,
) -> Result<CallReceipt, CallError> {
    validate_arguments(method, &arguments)?;
    let operation_id = operation.unwrap_or_else(uuid::Uuid::new_v4).to_string();
    let connection = bind_bus(address, session).await?;
    let call = plugin_call(
        &connection,
        plugin_id,
        method_name,
        &arguments,
        &operation_id,
    );
    let result = match live {
        None => call.await?,
        Some(live) => {
            let progress = Proxy::new(
                &connection,
                PLUGIN_BUS_NAME,
                format!("/org/opdbus/v1/plugins/{plugin_id}"),
                PLUGIN_INTERFACE,
            )
            .await
            .ok();
            tokio::pin!(call);
            let mut tick = tokio::time::interval(PROGRESS_POLL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let poll = async {
                    tick.tick().await;
                    let proxy = progress.as_ref()?;
                    if !live.wanted.load(std::sync::atomic::Ordering::Acquire) {
                        return None;
                    }
                    proxy
                        .call::<_, _, Vec<u8>>("ReadProgress", &(operation_id.as_str(),))
                        .await
                        .ok()
                };
                tokio::select! {
                    biased;
                    result = &mut call => break result?,
                    document = poll => {
                        if let Some(document) = document.filter(|document| !document.is_empty()) {
                            *live.document.lock() = Some(document);
                        }
                    }
                }
            }
        }
    };
    receipt(plugin_id, method_name, method, result, &operation_id)
}

/// Connect to the plugins bus and bind this connection's unique name to one
/// identity. Container root is remapped on the host. ANONYMOUS still gives
/// the daemon the pid and pidfd for current-container binding. Selecting a
/// session explicitly also requires EXTERNAL authentication as host root.
async fn bind_bus(address: &str, session: &str) -> Result<zbus::Connection, CallError> {
    let builder = zbus::connection::Builder::address(address)
        .map_err(|error| CallError::Transport(format!("bus address {address}: {error}")))?
        .auth_mechanism(if session.is_empty() {
            zbus::connection::AuthMechanism::Anonymous
        } else {
            zbus::connection::AuthMechanism::External
        });
    let connection = tokio::time::timeout(NEGOTIATION_TIMEOUT, builder.build())
        .await
        .map_err(|_| CallError::Transport("plugins bus connection timed out".into()))?
        .map_err(|error| CallError::Transport(format!("plugins bus connection: {error}")))?;
    let caller = Proxy::new(
        &connection,
        PLUGIN_BUS_NAME,
        CALLER_OBJECT_PATH,
        CALLER_INTERFACE,
    )
    .await
    .map_err(|error| CallError::Transport(format!("caller bind proxy: {error}")))?;
    let bound: bool = tokio::time::timeout(NEGOTIATION_TIMEOUT, async {
        if session.is_empty() {
            caller.call("BindCurrentContainer", &()).await
        } else {
            caller.call("Bind", &(session,)).await
        }
    })
    .await
    .map_err(|_| CallError::Transport("caller identity bind timed out".into()))?
    .map_err(|error| CallError::Registration(error.to_string()))?;
    if !bound {
        return Err(CallError::Registration(
            "bridge declined the binding".into(),
        ));
    }
    drop(caller);
    Ok(connection)
}

/// Open one schema-declared stream through the mount's already-bound bus
/// connection. The bridge keeps the browser socket; only bounded chunks cross
/// this generic transport, and every RPC is re-authorized there.
pub(crate) async fn duplex_over_bus(
    address: &str,
    session: &str,
    plugin: &str,
    stream: &str,
    schema_hash: &str,
    declaration: &DuplexStreamDecl,
    open: crate::fuse_fs::DuplexOpen,
) -> Result<Box<dyn crate::fuse_fs::BoundDuplexStream>, CallError> {
    let connection = bind_bus(address, session).await?;
    let proxy = Proxy::new_owned(
        connection,
        PLUGIN_BUS_NAME,
        CALLER_OBJECT_PATH,
        CALLER_INTERFACE,
    )
    .await
    .map_err(|error| CallError::Transport(format!("duplex proxy: {error}")))?;
    crate::remote_duplex::RemoteDuplex::open(
        proxy,
        plugin,
        stream,
        schema_hash,
        declaration,
        open,
    )
    .await
}

pub async fn publication(address: &str, session: &str, catalog: &str, generation: u64) -> Result<Box<dyn crate::publication::Source>, i32> {
    let connection = bind_bus(address, session).await.map_err(|e| e.errno())?;
    let proxy = Proxy::new_owned(connection, PLUGIN_BUS_NAME, CALLER_OBJECT_PATH, CALLER_INTERFACE)
        .await.map_err(|_| libc::EIO)?;
    let status: i32 = proxy.call("OpenPublication", &(catalog, generation)).await.map_err(|_| libc::EIO)?;
    if status != 0 { return Err(status); }
    struct Remote(Proxy<'static>);
    impl crate::publication::Readiness for Remote {
        fn wait(&self) -> crate::publication::Pending<'_, bool> {
            Box::pin(async move {
                let (errno, pending): (i32, bool) = self.0.call("WaitPublication", &()).await.map_err(|_| libc::EPIPE)?;
                if errno == 0 { Ok(pending) } else { Err(errno) }
            })
        }
    }
    impl crate::publication::Source for Remote {
        fn readiness(&self) -> Result<std::sync::Arc<dyn crate::publication::Readiness>, i32> {
            Ok(std::sync::Arc::new(Remote(self.0.clone())))
        }
        fn query(&mut self, req: crate::publication::Request, schema: Option<String>) -> crate::publication::Pending<'_, Vec<u8>> {
            Box::pin(async move {
                let request = serde_json::to_string(&req).map_err(|_| libc::EINVAL)?;
                let (errno, bytes): (i32, Vec<u8>) = self.0.call("ReadPublication", &(request, schema.unwrap_or_default())).await.map_err(|_| libc::EIO)?;
                if errno == 0 { Ok(bytes) } else { Err(errno) }
            })
        }
        fn bind_carrier(&mut self, carrier: crate::publication::CarrierRef) -> crate::publication::Pending<'_, ()> {
            Box::pin(async move {
                // A different sender owns the connection; only its single-use
                // rendezvous can name it here.
                let crate::publication::CarrierRef::Rendezvous(token) = carrier else { return Err(libc::EINVAL) };
                let errno: i32 = self.0.call("BindConfirmations", &(token.to_string(),)).await.map_err(|_| libc::EIO)?;
                if errno == 0 { Ok(()) } else { Err(errno) }
            })
        }
    }
    Ok(Box::new(Remote(proxy)))
}

/// Authority-only maintenance query. It accepts no operation arguments and
/// cannot dispatch a method; the bridge reuses its protected current evaluator.
pub async fn authorize_transport(
    route: &crate::fuse_fs::CallRoute,
    plugin: &str,
    method: &str,
    declaration: &MethodDecl,
) -> Result<(), CallError> {
    let capability = declaration
        .required_capability
        .as_deref()
        .filter(|cap| !cap.is_empty())
        .ok_or_else(|| {
            CallError::Refused("sealed method has no exact required capability".into())
        })?;
    let connection = match route {
        crate::fuse_fs::CallRoute::Bus { address, session } => bind_bus(address, session).await?,
        crate::fuse_fs::CallRoute::Local(executor) => {
            return executor.authorize(plugin, method, declaration);
        }
    };
    granted(
        ask_authorizer(&connection, plugin, method, capability).await?,
        capability,
    )
}

fn granted(allowed: bool, capability: &str) -> Result<(), CallError> {
    if !allowed {
        return Err(CallError::Refused(format!(
            "required_capability={capability}"
        )));
    }
    Ok(())
}

/// The mount's own bound connection for `AuthorizeMethod`, and the runtime that
/// drives it. One call opens its file several times and each open asks, so
/// binding a new connection for every question made one call log in a dozen
/// times. The bridge still checks the bound caller on every question.
struct Authorizer {
    runtime: tokio::runtime::Runtime,
    bound: tokio::sync::Mutex<HashMap<(String, String), zbus::Connection>>,
}

static AUTHORIZER: LazyLock<std::io::Result<Authorizer>> = LazyLock::new(|| {
    Ok(Authorizer {
        runtime: tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("3tchedfs-grants")
            .enable_all()
            .build()?,
        bound: Default::default(),
    })
});

/// `authorize_transport` for the mount's own threads, on the kept connection.
/// A question it cannot answer, such as after a bridge restart or a new login,
/// is asked once more on a connection bound afresh, and that answer stands.
pub(crate) fn authorize_mounted(
    route: &crate::fuse_fs::CallRoute,
    plugin: &str,
    method: &str,
    declaration: &MethodDecl,
) -> Result<(), CallError> {
    let (address, session) = match route {
        crate::fuse_fs::CallRoute::Bus { address, session } => (address, session),
        crate::fuse_fs::CallRoute::Local(executor) => {
            return executor.authorize(plugin, method, declaration);
        }
    };
    let capability = declaration
        .required_capability
        .as_deref()
        .filter(|cap| !cap.is_empty())
        .ok_or_else(|| {
            CallError::Refused("sealed method has no exact required capability".into())
        })?;
    let authorizer = AUTHORIZER
        .as_ref()
        .map_err(|error| CallError::Transport(format!("authorizer runtime: {error}")))?;
    let key = (address.clone(), session.clone());
    let allowed = authorizer.runtime.block_on(async {
        let kept = authorizer.bound.lock().await.get(&key).cloned();
        if let Some(connection) = kept
            && let Ok(allowed) = ask_authorizer(&connection, plugin, method, capability).await
        {
            return Ok(allowed);
        }
        let connection = bind_bus(address, session).await?;
        let allowed = ask_authorizer(&connection, plugin, method, capability).await?;
        authorizer.bound.lock().await.insert(key, connection);
        Ok::<_, CallError>(allowed)
    })?;
    granted(allowed, capability)
}

/// Ask the bridge whether the identity bound to `connection` holds the grant.
async fn ask_authorizer(
    connection: &zbus::Connection,
    plugin: &str,
    method: &str,
    capability: &str,
) -> Result<bool, CallError> {
    let proxy = Proxy::new(
        connection,
        PLUGIN_BUS_NAME,
        format!("/org/opdbus/v1/plugins/{plugin}"),
        PLUGIN_INTERFACE,
    )
    .await
    .map_err(|_| {
        CallError::Refused(format!(
            "current authorizer unavailable; required_capability={capability}"
        ))
    })?;
    tokio::time::timeout(
        NEGOTIATION_TIMEOUT,
        proxy.call("AuthorizeMethod", &(method, capability)),
    )
    .await
    .map_err(|_| {
        CallError::Refused(format!(
            "current authorizer timed out; required_capability={capability}"
        ))
    })?
    .map_err(|_| {
        CallError::Refused(format!(
            "current exact grant refused; required_capability={capability}"
        ))
    })
}

/// Send a mounted operation over an already established plugins connection.
/// The bus owner independently enforces the sender binding and operation grant.
pub async fn plugin_call(
    connection: &zbus::Connection,
    plugin_id: &str,
    method_name: &str,
    arguments: &Value,
    operation_id: &str,
) -> Result<Value, CallError> {
    let proxy = tokio::time::timeout(
        NEGOTIATION_TIMEOUT,
        Proxy::new(
            connection,
            PLUGIN_BUS_NAME,
            format!("/org/opdbus/v1/plugins/{plugin_id}"),
            PLUGIN_INTERFACE,
        ),
    )
    .await
    .map_err(|_| CallError::Transport("plugin proxy timed out".into()))?
    .map_err(|error| CallError::Transport(format!("plugin proxy: {error}")))?;
    let json_args = serde_json::to_string(arguments)
        .map_err(|error| CallError::Arguments(format!("serialize arguments: {error}")))?;
    let response: String = tokio::time::timeout(
        METHOD_RESPONSE_TIMEOUT,
        proxy.call(
            "CallWithOperationId",
            &(method_name.to_string(), json_args, operation_id.to_owned()),
        ),
    )
    .await
    .map_err(|_| {
        CallError::OutcomeUnknown(format!(
            "operation_id={operation_id}; method reply timed out; admitted work may continue"
        ))
    })?
    .map_err(|error| method_call_error(error, operation_id))?;
    if response.len() > op_state_store::method_receipt::MAX_METHOD_RECEIPT_BYTES {
        return Err(CallError::OutcomeUnknown(format!(
            "operation_id={operation_id}; method reply exceeds 16 MiB"
        )));
    }
    serde_json::from_str(&response).map_err(|error| {
        CallError::OutcomeUnknown(format!(
            "operation_id={operation_id}; invalid method reply JSON: {error}"
        ))
    })
}

fn method_call_error(error: zbus::Error, operation_id: &str) -> CallError {
    if matches!(&error, zbus::Error::MethodError(name, _, _)
        if name.as_str() == "org.freedesktop.DBus.Error.NotSupported")
        || matches!(&error, zbus::Error::FDO(fdo) if matches!(**fdo, zbus::fdo::Error::NotSupported(_)))
    {
        CallError::Unsupported(error.to_string())
    } else if refusal(&error) {
        CallError::Refused(error.to_string())
    } else {
        CallError::OutcomeUnknown(format!(
            "operation_id={operation_id}; method reply unavailable: {error}"
        ))
    }
}

fn refusal(error: &zbus::Error) -> bool {
    matches!(error, zbus::Error::MethodError(name, _, _)
        if name.as_str() == "org.freedesktop.DBus.Error.AccessDenied")
        || matches!(error, zbus::Error::FDO(fdo) if matches!(**fdo, zbus::fdo::Error::AccessDenied(_)))
}

pub fn validate_engine_receipt(
    plugin_id: &str,
    method_name: &str,
    method: &MethodDecl,
    value: &Value,
) -> Result<(), CallError> {
    let check = || -> anyhow::Result<()> {
        op_state_store::method_receipt::validate_json_size(
            value,
            op_state_store::method_receipt::MAX_METHOD_RECEIPT_BYTES,
        )?;
        let receipt: op_state_store::method_receipt::MethodExecutionReceipt =
            serde_json::from_value(value.clone())?;
        receipt.validate_attribution(plugin_id, method_name)?;
        op_state_store::method_receipt::validate_method_result(
            method.returns.as_ref(),
            &receipt.result,
        )
    };
    check().map_err(|error| {
        CallError::OutcomeUnknown(format!("unverifiable method receipt: {error}"))
    })
}

fn receipt(
    plugin_id: &str,
    method_name: &str,
    method: &MethodDecl,
    result: Value,
    operation_id: &str,
) -> Result<CallReceipt, CallError> {
    validate_engine_receipt(plugin_id, method_name, method, &result).map_err(|error| {
        CallError::OutcomeUnknown(format!("operation_id={operation_id}; {error}"))
    })?;
    if result["operation_id"] != operation_id {
        return Err(CallError::OutcomeUnknown(format!(
            "operation_id={operation_id}; reply operation id mismatch"
        )));
    }
    Ok(CallReceipt {
        plugin_id: plugin_id.to_string(),
        method: method_name.to_string(),
        subid: method.subid.clone(),
        required_capability: method.required_capability.clone(),
        side_effect: method.side_effect,
        idempotent: method.idempotent,
        result,
    })
}

/// Build the call receipt for an in-process executor result. The executor
/// returns the same `MethodExecutionReceipt` JSON the bus transport carries;
/// attribution, operation-id and result-schema validation are identical.
pub fn receipt_for_local_result(
    plugin_id: &str,
    method_name: &str,
    method: &MethodDecl,
    result: Value,
    operation_id: &str,
) -> Result<CallReceipt, CallError> {
    receipt(plugin_id, method_name, method, result, operation_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_reply_retains_refusal_and_recovery_without_reclassifying_failures() {
        let operation = "00000000-0000-4000-8000-000000000001";
        let message = format!("method_failed_before_effect; operation_id={operation}; omit --edit");
        let refused = method_call_error(
            zbus::fdo::Error::NotSupported(message.clone()).into(),
            operation,
        );
        assert!(matches!(&refused, CallError::Unsupported(_)));
        assert_eq!(refused.errno(), libc::EOPNOTSUPP);
        assert_eq!(refused.stage(), "call");
        assert_eq!(refused.operation_id(), Some(operation));
        assert!(refused.to_string().contains("omit --edit"));
        let uncertain = method_call_error(zbus::fdo::Error::Failed(message).into(), operation);
        assert!(matches!(&uncertain, CallError::OutcomeUnknown(_)));
        assert_eq!(uncertain.errno(), libc::EIO);
        assert_eq!(uncertain.operation_id(), Some(operation));
        let denied = method_call_error(
            zbus::fdo::Error::AccessDenied("denied".into()).into(),
            operation,
        );
        assert!(matches!(&denied, CallError::Refused(_)));
        assert_eq!(denied.errno(), libc::EACCES);
    }
}
