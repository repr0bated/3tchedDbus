//! The mounted desktop authority exists only on the prepared call's caller.
//! A route ID, an operation ID and an ordinary verified caller cannot create it.

use super::*;
use _3tched_fs::fuse_fs::DesktopExchange;
use _3tched_fs::mounted::{DesktopCommand, DesktopDecision, DesktopRefusal, DesktopStatus};
use op_plugins::state_plugins::browser_desktop::PLUGIN_NAME;
use uuid::Uuid;

const OPEN: &str = "open";

/// One particular accepted stream, not the queue of carriers for this login.
pub(super) struct Carrier {
    runtime: Arc<Runtime>,
    handle: tokio::runtime::Handle,
    mount: Uuid,
    caller: VerifiedCaller,
    binding: ContainerBinding,
    lease: crate::browser_route_generation::Lease,
    fingerprint: crate::browser_route_generation::ExactBindingFingerprint,
    carrier_schema: String,
    // A keep-alive connection may carry successive opens. The operation
    // and guard are single use, and only one live exchange may occupy it.
    exchange: Mutex<Option<DesktopExchange>>,
    ended: AtomicBool,
}

impl Carrier {
    /// The same accepted descriptor owns both desktop pairing and the
    /// per-request TLS observation. A TLS read never opens a desktop.
    pub(super) async fn read_tls(
        &self, info: _3tched_fs::mounted::NegotiatedTls, operation: Uuid,
    ) -> Result<Value, CallError> {
        let validate = || {
            if self.ended.load(Ordering::Acquire) || !self.lease.is_active()
                || self.runtime.fuse_calls().binding_for_mount(self.mount).as_ref() != Some(&self.binding)
            {
                return Err(CallError::Refused("TLS carrier ended".into()));
            }
            Ok(())
        };
        validate()?;
        let mut caller = self.caller.clone();
        caller.tls_connection = Some((operation, info));
        let receipt = mounted_receipt(
            &self.runtime, caller, self.mount, "tls", "get_connection", serde_json::json!({}), operation,
        ).await?;
        validate()?;
        Ok(receipt)
    }

    /// A proposal decision rides the same accepted descriptor: the caller is
    /// this connection's own, and the proof names only this call file's
    /// operation and this connection's delivery record.
    pub(super) async fn decide(
        &self, arguments: Value, operation: Uuid, carrier: Arc<crate::ui_decision::DecisionCarrier>,
    ) -> Result<Value, CallError> {
        let validate = || {
            if self.ended.load(Ordering::Acquire) || !self.lease.is_active() || !carrier.live()
                || self.runtime.fuse_calls().binding_for_mount(self.mount).as_ref() != Some(&self.binding)
            {
                return Err(CallError::Refused("browser carrier ended".into()));
            }
            Ok(())
        };
        validate()?;
        let mut caller = self.caller.clone();
        caller.ui_decision = Some(crate::ui_decision::UiDecisionProof { operation, carrier: carrier.clone() });
        let receipt = mounted_receipt(
            &self.runtime, caller, self.mount, crate::ui_decision::PLUGIN, crate::ui_decision::DECIDE,
            arguments, operation,
        ).await?;
        validate()?;
        // The decision returns its disposition only. An acceptance releases
        // the original action separately, as this connection's requester.
        if receipt["operation_id"] == operation.to_string()
            && let Some(proposal) = crate::ui_decision::accepted(&receipt["result"])
        {
            self.handle.spawn(crate::ui_decision::readmit(self.runtime.clone(), self.caller.clone(), proposal));
        }
        Ok(receipt)
    }

    /// A provider attachment step rides the same accepted descriptor, as
    /// this connection's own caller and for this call file's operation only.
    pub(super) async fn attach_provider(
        &self, method: &str, arguments: Value, operation: Uuid, carrier: Arc<crate::ui_decision::DecisionCarrier>,
    ) -> Result<Value, CallError> {
        if !crate::desktop_provider::is_attachment(crate::desktop_provider::PLUGIN, method) {
            return Err(CallError::Refused("not a provider attachment step".into()));
        }
        let validate = || {
            if self.ended.load(Ordering::Acquire) || !self.lease.is_active() || !carrier.live()
                || self.runtime.fuse_calls().binding_for_mount(self.mount).as_ref() != Some(&self.binding)
            {
                return Err(CallError::Refused("browser carrier ended".into()));
            }
            Ok(())
        };
        validate()?;
        let mut caller = self.caller.clone();
        caller.provider_attachment = Some(crate::desktop_provider::ProviderProof { operation, carrier: carrier.clone() });
        let receipt = mounted_receipt(
            &self.runtime, caller, self.mount, crate::desktop_provider::PLUGIN, method, arguments, operation,
        ).await?;
        validate()?;
        Ok(receipt)
    }

    pub(super) fn new(mount: &FuseExecutor, stream: &PreparedDuplex) -> Arc<Self> {
        Arc::new(Self {
            runtime: mount.runtime.clone(),
            handle: mount.handle.clone(),
            mount: mount.mount,
            caller: stream.caller.clone(),
            binding: stream.binding.clone(),
            lease: stream.lease.clone(),
            fingerprint: stream.fingerprint,
            carrier_schema: stream.schema_hash.clone(),
            exchange: Mutex::new(None),
            ended: AtomicBool::new(false),
        })
    }

    pub(super) fn close(&self) {
        self.ended.store(true, Ordering::Release);
        let current = self.exchange.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(exchange) = current {
            exchange.close();
        }
    }

    pub(super) fn bind(
        self: &Arc<Self>,
        instance: Uuid,
        schema_hash: &str,
        declaration: &MethodDecl,
        exchange: DesktopExchange,
    ) -> Result<Box<dyn BoundLocalCall>, CallError> {
        let denied = || CallError::Refused("mounted desktop binding unavailable".into());
        let mount = self.runtime.fuse_calls().select(&self.binding).map_err(|_| denied())?;
        let (pinned, method) = self.runtime.pinned_method(PLUGIN_NAME, OPEN).map_err(|_| denied())?;
        if mount.key != self.mount || mount.instance != instance
            || pinned.schema_hash != schema_hash || !same_declaration(&method, declaration)
        {
            return Err(denied());
        }
        let binding = DesktopBinding {
            carrier: self.clone(),
            detached: mount.detached.subscribe(),
            schema_hash: schema_hash.into(),
            exchange: exchange.clone(),
        };
        if !binding.live() {
            binding.close();
            return Err(denied());
        }
        let target = CheckpointTarget {
            operation_id: exchange.operation_id(),
            plugin_id: PLUGIN_NAME.to_owned(),
            method: OPEN.to_owned(),
            schema_hash: pinned.schema_hash,
            arguments_digest: crate::core::BridgeCore::method_value_digest(&serde_json::json!({}))
                .map_err(|_| denied())?,
            result_digest: None,
            attribution: None,
        };
        {
            // Serialize replacement with carrier shutdown. Each old waiter
            // retains only its own exchange, so it cannot close a new one.
            let mut slot = self.exchange.lock().map_err(|_| denied())?;
            if !binding.live() || slot.as_ref().is_some_and(DesktopExchange::live) {
                return Err(denied());
            }
            *slot = Some(exchange.clone());
        }
        let mut caller = self.caller.clone();
        caller.authority = Arc::new(DesktopAuthority(binding.clone()));
        // The FUSE worker owns a short-lived Tokio runtime. Lifetime handling
        // must instead outlive that worker on the bridge's own runtime.
        self.handle.spawn(async move { binding.closed().await });
        Ok(Box::new(PreparedExecutor {
            runtime: self.runtime.clone(),
            mount_caller: self.caller.clone(),
            call: PreparedCall {
                mount: self.mount,
                caller,
                target,
                state: Arc::new(CallState(AtomicU8::new(BOUND))),
                completed: PreparedCompletion::Desktop(exchange, self.handle.clone()),
            },
        }))
    }
}

#[derive(Clone)]
pub(crate) struct DesktopBinding {
    carrier: Arc<Carrier>,
    detached: tokio::sync::watch::Receiver<bool>,
    schema_hash: Arc<str>,
    exchange: DesktopExchange,
}

impl DesktopBinding {
    pub(crate) fn operation_id(&self) -> Uuid { self.exchange.operation_id() }
    pub(crate) fn native_uuid(&self) -> &str { &self.carrier.binding.native_uuid }
    pub(crate) fn native_name(&self) -> &str { &self.carrier.binding.native_name }
    pub(crate) fn init_pid(&self) -> u32 { self.carrier.binding.init_pid }
    pub(crate) fn host_init(&self) -> anyhow::Result<op_cozo_store::DesktopInit> { self.carrier.binding.desktop_init() }
    pub(crate) fn generation(&self) -> u64 { self.carrier.lease.generation() }
    pub(crate) fn expires_at(&self) -> i64 { self.carrier.lease.expires_at() }

    pub(crate) fn live(&self) -> bool {
        !self.carrier.ended.load(Ordering::Acquire)
            && self.carrier.lease.is_active()
            && self.detached.has_changed().is_ok()
            && !*self.detached.borrow()
            && self.exchange.live()
    }

    pub(crate) async fn revalidate(&self) -> Result<()> {
        let carrier = &self.carrier;
        ensure!(self.live(), "desktop carrier ended");
        let runtime = &carrier.runtime;
        let (stream, _) = runtime.pinned_duplex_stream(BROWSER_CARRIER_PLUGIN, BROWSER_CARRIER_STREAM)?;
        let (method, _) = runtime.pinned_method(PLUGIN_NAME, OPEN)?;
        ensure!(stream.schema_hash == carrier.carrier_schema && method.schema_hash == &*self.schema_hash,
            "desktop schema changed");
        // Use the original mount authority here; the prepared caller wraps it
        // and recursing back into that wrapper would not establish a new proof.
        runtime.authorize_duplex_stream(&carrier.caller, BROWSER_CARRIER_PLUGIN, BROWSER_CARRIER_STREAM).await?;
        runtime.authorize_nested(&carrier.caller, PLUGIN_NAME, OPEN).await?;
        runtime.fuse_calls().routes.validate(&carrier.lease, &carrier.fingerprint, chrono::Utc::now().timestamp())?;
        ensure!(self.live(), "desktop binding ended");
        Ok(())
    }

    pub(crate) fn prepare(&self) -> Result<()> {
        ensure!(self.live(), "desktop carrier ended");
        self.exchange.prepare()
    }

    pub(crate) async fn request(&self) -> Option<DesktopRequest> {
        let request = self.exchange.request().await?;
        if !self.live() {
            self.close();
            return None;
        }
        Some(DesktopRequest { command: request.command, binding: self.clone(), request })
    }

    pub(crate) async fn confirmed(&self) -> bool {
        self.exchange.confirmed().await && self.live()
    }

    pub(crate) async fn receipt_offered(&self) -> Option<std::time::Instant> {
        self.exchange.receipt_offered().await
    }

    pub(crate) fn activate(&self, control: bool) -> Result<()> {
        ensure!(self.live(), "desktop carrier ended");
        self.exchange.activate(control)
    }

    pub(crate) fn status(&self) -> DesktopStatus { self.exchange.status() }
    pub(crate) fn downgrade(&self) { self.exchange.downgrade(); }
    pub(crate) fn refuse(&self, reason: DesktopRefusal) { self.exchange.refuse(reason); }
    pub(crate) fn close(&self) { self.exchange.close(); }

    pub(crate) async fn closed(&self) {
        let mut detached = self.detached.clone();
        if self.live() {
            tokio::select! {
                _ = self.exchange.closed() => (),
                _ = lease_ended(self.carrier.lease.clone()) => (),
                _ = detached.changed() => (),
            }
        }
        self.close();
    }
}

pub(crate) struct DesktopRequest {
    pub(crate) command: DesktopCommand,
    binding: DesktopBinding,
    request: _3tched_fs::fuse_fs::DesktopRequest,
}

impl DesktopRequest {
    pub(crate) fn respond(self, decision: DesktopDecision) -> bool {
        if !self.binding.live() {
            self.binding.close();
            return false;
        }
        self.request.respond(decision)
    }
}

struct DesktopAuthority(DesktopBinding);

#[async_trait::async_trait]
impl CallerAuthority for DesktopAuthority {
    async fn revalidate(&self) -> Result<()> {
        self.0.revalidate().await
    }

    fn take_desktop(&self, caller: &VerifiedCaller, operation: Uuid) -> Option<DesktopBinding> {
        let original = &self.0.carrier.caller;
        if !std::ptr::addr_eq(caller.authority.as_ref(), self)
            || caller.claims() != original.claims()
            || caller.principal_id != original.principal_id
            || caller.session_id != original.session_id
            || caller.session_genesis != original.session_genesis
            || caller.trace_id != original.trace_id
            || !self.0.live() || !self.0.exchange.consume(operation)
        {
            return None;
        }
        Some(self.0.clone())
    }
}
