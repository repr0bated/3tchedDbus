//! The bridge end of the Linux provider channels (design §3). The bridge
//! opens each channel with its own fresh challenge and epoch, and accepts a
//! proof only as an answer to that exact challenge, once. The channel
//! verifies every record under the identity's perspective key and signs
//! its own with the control plane's; checking the proof's bindings is the
//! caller's, against values it derived itself. Nothing in a record is
//! trusted for them.

use op_linux_desktop::wire::{self, Channel, Keys, Kind, Record, Signer, Subprotocol, WireError};
use serde_json::{Map, Value, json};

pub(crate) const CHALLENGE_BYTES: usize = 32;

#[derive(Clone)]
pub(crate) struct ProviderHandshake {
    channel: Channel,
    challenge: [u8; CHALLENGE_BYTES],
}

impl ProviderHandshake {
    /// A channel with a fresh random challenge, and the first record to send.
    pub(crate) fn open(
        protocol: Subprotocol,
        epoch: u64,
        bindings: Map<String, Value>,
        keys: Keys,
    ) -> anyhow::Result<(Self, Vec<u8>)> {
        let mut challenge = [0u8; CHALLENGE_BYTES];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut challenge)
            .map_err(|_| anyhow::anyhow!("no secure randomness for a provider challenge"))?;
        Self::with_challenge(protocol, epoch, challenge, bindings, keys)
    }

    fn with_challenge(
        protocol: Subprotocol,
        epoch: u64,
        challenge: [u8; CHALLENGE_BYTES],
        bindings: Map<String, Value>,
        keys: Keys,
    ) -> anyhow::Result<(Self, Vec<u8>)> {
        let mut channel = Channel::bridge(protocol, keys);
        let mut body = bindings;
        body.insert("challenge".into(), Value::String(wire::encode_bytes(&challenge)));
        body.insert("connection_epoch".into(), Value::String(epoch.to_string()));
        let bytes = channel.send(Kind::Challenge, body)?;
        Ok((Self { channel, challenge }, bytes))
    }

    /// The provider's proof, signed under the role's key and checked as the
    /// one answer to this challenge.
    pub(crate) fn proof(&mut self, bytes: &[u8]) -> Result<Record, WireError> {
        let mut probe = self.channel.clone();
        let record = probe.receive(bytes)?;
        let echoed = match record.body.get("challenge") {
            Some(Value::String(text)) => wire::parse_bytes(text)?,
            _ => return Err(WireError::Shape),
        };
        if echoed != self.challenge {
            return Err(WireError::Shape);
        }
        self.channel = probe;
        Ok(record)
    }

    /// Completes the handshake once the caller verified the proof.
    pub(crate) fn attach(mut self, body: Map<String, Value>) -> Result<(Channel, Vec<u8>), WireError> {
        let bytes = self.channel.send(Kind::Attached, body)?;
        Ok((self.channel, bytes))
    }
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

// The attachment itself (design §3). The door relays each step through the
// mounted call file bound to its own carrier; this is the only place that
// decides. A connection gets one handshake: refused, expired or replaced,
// it leaves nothing to retry on that connection.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Instant;

use op_cozo_store::{BindingState, DesktopRole};
use op_linux_desktop::transport::{EXPORTER_BYTES, PROOF_TIMEOUT};
use op_plugins::state_plugins::browser_carrier::{
    AcknowledgeProviderRevocationInput, AcknowledgeProviderRevocationOutput, BeginProviderAttachmentInput,
    BeginProviderAttachmentOutput, CompleteProviderAttachmentInput, CompleteProviderAttachmentOutput,
    ProviderSubprotocol,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::core::BackendStateUpdate;
use crate::runtime::{BackendContext, BackendOutcome, RuntimeError, VerifiedCaller};
use crate::ui_decision::DecisionCarrier;

pub(crate) const PLUGIN: &str = "browser_carrier";
pub(crate) const BEGIN: &str = "begin_provider_attachment";
pub(crate) const COMPLETE: &str = "complete_provider_attachment";
pub(crate) const ACKNOWLEDGE: &str = "acknowledge_provider_revocation";
/// A role binding's verifier names the identity's own perspective key as
/// `perspective:<standard base64>`. The key itself is read from the identity
/// volume's Decoy-signed binding, never from a socket.
const VERIFIER_PREFIX: &str = "perspective:";

pub(crate) fn is_attachment(plugin: &str, method: &str) -> bool {
    plugin == PLUGIN && matches!(method, BEGIN | COMPLETE | ACKNOWLEDGE)
}

/// Attached only by the mounted carrier paths, for exactly the call file's
/// own operation. Never deserialized, copied from a request or inherited.
#[derive(Clone)]
pub(crate) struct ProviderProof {
    pub(crate) operation: Uuid,
    pub(crate) carrier: Arc<DecisionCarrier>,
}

fn live_carrier(caller: &VerifiedCaller, operation: Uuid) -> Option<Arc<DecisionCarrier>> {
    caller.provider_attachment.as_ref()
        .filter(|proof| proof.operation == operation && proof.carrier.live() && proof.carrier.same_caller(caller))
        .map(|proof| proof.carrier.clone())
}

/// Reject before admission any attachment step that did not arrive on the
/// live connection it attaches.
pub(crate) fn require_carrier(caller: &VerifiedCaller, operation: Uuid) -> Result<Arc<DecisionCarrier>, RuntimeError> {
    match live_carrier(caller, operation) {
        Some(carrier) if caller.call_path().is_empty() => Ok(carrier),
        _ => Err(RuntimeError::denied("a provider attachment requires the live connection that carries it")),
    }
}

/// Verify inside native dispatch that the attachment step is still bound to
/// its live connection and is running as the single top-level call.
pub(crate) fn require_dispatched_carrier(
    caller: &VerifiedCaller,
    operation: Uuid,
    method: &str,
) -> Result<Arc<DecisionCarrier>, RuntimeError> {
    let top_level = matches!(
        caller.call_path(),
        [(plugin, called)] if plugin == PLUGIN && called == method && is_attachment(plugin, called)
    );
    match live_carrier(caller, operation) {
        Some(carrier) if top_level => Ok(carrier),
        _ => Err(RuntimeError::denied("a provider attachment requires the live connection that carries it")),
    }
}

/// This connection's one provider handshake.
pub(crate) enum Attachment {
    Pending(Box<Pending>),
    Attached(Attached),
    Spent,
}

pub(crate) struct Pending {
    id: Uuid,
    protocol: Subprotocol,
    handshake: ProviderHandshake,
    deadline: Instant,
    binding: Binding,
    route_generation: u64,
    session_epoch: String,
}

#[derive(Clone, PartialEq, Eq)]
struct Binding {
    installation_id: String,
    binding_revision: u64,
    verifier: String,
}

/// A verified provider on this connection. Work reaches it only from an
/// operation the runtime already admitted.
pub(crate) struct Attached {
    id: Uuid,
    protocol: Subprotocol,
    channel: Channel,
    binding: Binding,
    consent: Option<Consent>,
    /// The connector's merged revocation pair, durable in the binding.
    floors: Option<(u64, u64)>,
    reserves: bool,
    expect_ack: bool,
    /// The route generation this attachment and its work are bound to.
    generation: u64,
    /// The door's one relay of this channel's records.
    stream: Option<Arc<Pipe>>,
    /// The one native operation this channel may carry.
    in_flight: Option<InFlight>,
    /// A backend disable stopped new work; only its revocation remains.
    fenced: bool,
}

impl Drop for Attached {
    // However the attachment ends, its relay ends with it and the work in
    // flight learns at once that its outcome is unknown.
    fn drop(&mut self) {
        if let Some(stream) = &self.stream {
            stream.close();
        }
    }
}

/// The connector's local consent, as it proved it. `off` only reconciles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Consent {
    Off,
    Inspect,
    Control,
}

impl Consent {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "inspect" => Some(Self::Inspect),
            "control" => Some(Self::Control),
            _ => None,
        }
    }
}

/// One live provider per login, session and role. A slot lives only while
/// its connection, its lease and its attachment do.
type SlotKey = (String, String, &'static str);
static SLOTS: LazyLock<Mutex<HashMap<SlotKey, Weak<DecisionCarrier>>>> = LazyLock::new(Default::default);
// Serialize binding/floor decisions with publishing a verified attachment.
// Never hold this lock while waiting for the provider's handshake or reply.
pub(crate) static BINDING_PUBLICATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) fn retire_obsolete(caller: &VerifiedCaller, resources: Option<&op_cozo_store::DesktopResources>) {
    let mut slots = SLOTS.lock().unwrap_or_else(|error| error.into_inner());
    for (protocol, role) in [(Subprotocol::App, DesktopRole::Connector), (Subprotocol::Executor, DesktopRole::Executor)] {
        let key = slot_key(caller, protocol);
        let Some(carrier) = slots.get(&key).and_then(Weak::upgrade) else { continue };
        let mut state = carrier.provider().lock().unwrap_or_else(|error| error.into_inner());
        let current = resources.and_then(|resources| resources.role(role));
        if matches!((&*state, current), (Some(Attachment::Attached(attached)), Some((installation, binding)))
            if attached.binding.installation_id == installation.installation_id
                && attached.binding.binding_revision == binding.binding_revision
                && attached.binding.verifier == binding.verifier
                && attached.floors.is_none_or(|pair| pair == (binding.revocation.local_floor, binding.revocation.remote_floor))) {
            continue;
        }
        *state = Some(Attachment::Spent);
        slots.remove(&key);
    }
}

fn holds_slot(carrier: &DecisionCarrier) -> bool {
    carrier.live()
        && carrier.provider().lock().is_ok_and(|state| {
            matches!(&*state, Some(Attachment::Attached(attached)) if attached.reserves)
        })
}

/// Connection epochs never repeat, across restarts too.
static EPOCH: AtomicU64 = AtomicU64::new(0);

fn next_epoch() -> u64 {
    let floor = chrono::Utc::now().timestamp_millis().max(1) as u64;
    let mut current = EPOCH.load(Ordering::Acquire);
    loop {
        let next = current.max(floor - 1) + 1;
        match EPOCH.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return next,
            Err(seen) => current = seen,
        }
    }
}

/// Opaque per login: it changes with the session or its genesis, and names
/// neither.
pub(crate) fn session_epoch(session_id: &str, session_genesis: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"3tched-provider-session-v1\0");
    hash.update(session_id.as_bytes());
    hash.update([0]);
    hash.update(session_genesis.as_bytes());
    wire::encode_bytes(&hash.finalize())
}

fn denied(reason: &'static str) -> RuntimeError {
    RuntimeError::denied(reason)
}

fn parse<T: serde::de::DeserializeOwned>(args: &Value) -> Result<T, RuntimeError> {
    serde_json::from_value(args.clone()).map_err(|error| RuntimeError::before_effect(error.into()))
}

/// The caller's own enabled installation and role binding, read now.
async fn trusted_binding(ctx: &BackendContext<'_>, protocol: Subprotocol) -> Result<Binding, RuntimeError> {
    let resources = crate::desktop_resources::read_own(ctx.runtime.identity_store().clone(), ctx.caller)
        .await
        .map_err(RuntimeError::before_effect)?;
    let role = match protocol {
        Subprotocol::App => DesktopRole::Connector,
        Subprotocol::Executor => DesktopRole::Executor,
        Subprotocol::Mount => {
            // The mount is the identity itself: its key is the identity's own
            // perspective binding, with no installation or role binding.
            let identity = crate::runtime_misc::identity_perspective_binding(&ctx.caller.session_id)
                .map_err(RuntimeError::before_effect)?
                .ok_or_else(|| denied("the identity has no perspective key"))?;
            return Ok(Binding {
                installation_id: String::new(),
                binding_revision: 0,
                verifier: format!("{VERIFIER_PREFIX}{}", identity.perspective_pubkey_base64()),
            });
        }
    };
    resources
        .role(role)
        .filter(|(installation, binding)| {
            installation.state == BindingState::Enabled && binding.state == BindingState::Enabled
        })
        .map(|(installation, binding)| Binding {
            installation_id: installation.installation_id.clone(),
            binding_revision: binding.binding_revision,
            verifier: binding.verifier.clone(),
        })
        .ok_or_else(|| denied("this installation has no trusted binding for the provider role"))
}

/// The keys for one provider channel: the bridge signs with the control
/// plane's perspective key, and the provider's records must verify under the
/// caller identity's own, which the role binding pins.
fn role_keys(caller: &VerifiedCaller, binding: &Binding) -> anyhow::Result<Keys> {
    use anyhow::Context as _;
    let pinned = binding.verifier.strip_prefix(VERIFIER_PREFIX).context("the verifier is not a perspective key")?;
    let identity = crate::runtime_misc::identity_perspective_binding(&caller.session_id)?
        .context("the identity has no perspective key")?;
    anyhow::ensure!(identity.perspective_pubkey_base64() == pinned, "the role binding pins another perspective key");
    let bridge = Arc::new(
        crate::runtime_misc::control_plane_perspective()?
            .context("the bridge has no perspective key to sign with")?,
    );
    Ok(Keys::new(Signer::new(move |message| bridge.sign_provider_record(message).ok()), identity.perspective_pubkey))
}

/// What a proof must state, exactly: the challenge, its role, the exporter
/// of its own TLS connection, the bindings the bridge sent and, for the
/// connector, its consent and the revocation pair it was given under.
struct ProofClaims {
    exporter: Vec<u8>,
    route_generation: u64,
    session_epoch: String,
    installation_id: String,
    binding_revision: u64,
    consent: Option<Consent>,
    floors: Option<(u64, u64)>,
}

impl ProofClaims {
    fn parse(protocol: Subprotocol, body: &Map<String, Value>) -> Option<Self> {
        let app = matches!(protocol, Subprotocol::App);
        // The mount has no installation: it proves the identity itself.
        let mount = matches!(protocol, Subprotocol::Mount);
        let mut fields = vec!["challenge", "role", "exporter", "route_generation", "session_epoch"];
        if !mount {
            fields.extend(["installation_id", "binding_revision"]);
        }
        if app {
            fields.extend(["consent", "local_floor", "remote_floor"]);
        }
        if body.len() != fields.len() || !fields.iter().all(|field| body.contains_key(*field)) {
            return None;
        }
        let text = |name: &str| body.get(name)?.as_str();
        if text("role")? != protocol.provider().name() {
            return None;
        }
        Some(Self {
            exporter: wire::parse_bytes(text("exporter")?).ok()?,
            route_generation: wire::parse_u64(text("route_generation")?).ok()?,
            session_epoch: text("session_epoch")?.to_owned(),
            installation_id: if mount { String::new() } else { text("installation_id")?.to_owned() },
            binding_revision: if mount { 0 } else { wire::parse_u64(text("binding_revision")?).ok()? },
            consent: if app { Some(Consent::parse(text("consent")?)?) } else { None },
            floors: if app {
                Some((wire::parse_u64(text("local_floor")?).ok()?, wire::parse_u64(text("remote_floor")?).ok()?))
            } else {
                None
            },
        })
    }
}

fn slot_key(caller: &VerifiedCaller, protocol: Subprotocol) -> SlotKey {
    (caller.principal_id.clone(), caller.session_id.clone(), protocol.provider().name())
}

/// The caller's live attachment in this role, if one holds the slot.
fn slot_carrier(caller: &VerifiedCaller, protocol: Subprotocol) -> Option<Arc<DecisionCarrier>> {
    SLOTS.lock().ok()?
        .get(&slot_key(caller, protocol))
        .and_then(Weak::upgrade)
        .filter(|carrier| carrier.live() && carrier.same_caller(caller))
}

/// The live local consent of the caller's attached, relayed connector.
pub(crate) fn live_consent(caller: &VerifiedCaller) -> Option<Consent> {
    let carrier = slot_carrier(caller, Subprotocol::App)?;
    let state = carrier.provider().lock().ok()?;
    match &*state {
        Some(Attachment::Attached(attached))
            if attached.reserves && attached.stream.as_ref().is_some_and(|stream| !stream.closed()) =>
        {
            attached.consent
        }
        _ => None,
    }
}

/// A backend disable fences the connector's slot at once, before it
/// commits and before the connector has acknowledged anything. Work in
/// flight learns now that its outcome is unknown.
pub(crate) fn fence_connector(caller: &VerifiedCaller) -> Option<Arc<DecisionCarrier>> {
    let carrier = SLOTS.lock().ok()?.remove(&slot_key(caller, Subprotocol::App))?.upgrade()?;
    if let Ok(mut state) = carrier.provider().lock()
        && let Some(Attachment::Attached(attached)) = state.as_mut()
    {
        attached.reserves = false;
        attached.fenced = true;
        if let Some(flight) = attached.in_flight.as_mut() {
            flight.waiting = None;
        }
    }
    Some(carrier)
}

/// After a committed backend disable, push the new pair to the fenced
/// connector, which adopts it durably and acknowledges it. With no live
/// relay to carry it the attachment ends, and the connector reconciles
/// when it attaches again.
pub(crate) fn revoke_connector(carrier: &DecisionCarrier, pair: (u64, u64)) {
    let Ok(mut state) = carrier.provider().lock() else { return };
    let Some(Attachment::Attached(attached)) = state.as_mut() else { return };
    let body = object(json!({ "local_floor": pair.0.to_string(), "remote_floor": pair.1.to_string() }));
    let pushed = match attached.stream.clone() {
        Some(stream) if !stream.closed() => attached.channel.send(Kind::Revoke, body).is_ok_and(|bytes| stream.push(&bytes)),
        _ => false,
    };
    if pushed {
        attached.floors = Some(pair);
        attached.expect_ack = true;
    } else {
        *state = Some(Attachment::Spent);
    }
}

/// `browser_carrier.begin_provider_attachment` and
/// `browser_carrier.complete_provider_attachment`.
pub(crate) async fn dispatch(ctx: &BackendContext<'_>, method: &str, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    let carrier = require_dispatched_carrier(ctx.caller, ctx.operation_id, method)?;
    let result = match method {
        BEGIN => begin(ctx, &carrier, args).await?,
        COMPLETE => complete(ctx, &carrier, args).await?,
        ACKNOWLEDGE => acknowledge(ctx, &carrier, args).await?,
        _ => return Err(denied("not a provider attachment step")),
    };
    Ok(BackendOutcome {
        result,
        state: BackendStateUpdate::Unchanged,
        scope: ctx.caller.private_scope(),
        additional: Vec::new(),
        guard: None,
    })
}

async fn begin(ctx: &BackendContext<'_>, carrier: &Arc<DecisionCarrier>, args: &Value) -> Result<Value, RuntimeError> {
    let input: BeginProviderAttachmentInput = parse(args)?;
    let protocol = match input.subprotocol {
        ProviderSubprotocol::App => Subprotocol::App,
        ProviderSubprotocol::Executor => Subprotocol::Executor,
        ProviderSubprotocol::Mount => Subprotocol::Mount,
    };
    {
        let mut state = carrier.provider().lock().map_err(|_| denied("provider state unavailable"))?;
        if state.is_some() {
            return Err(denied("this connection already began a provider attachment"));
        }
        *state = Some(Attachment::Spent);
    }
    let binding = trusted_binding(ctx, protocol).await?;
    let keys = role_keys(ctx.caller, &binding).map_err(|_| denied("the provider role keys are unavailable"))?;
    let route_generation = carrier.lease().generation();
    let session_epoch = session_epoch(&ctx.caller.session_id, &ctx.caller.session_genesis);
    let bindings = object(json!({
        "role": protocol.provider().name(),
        "route_generation": route_generation.to_string(),
        "session_epoch": session_epoch,
    }));
    let (handshake, challenge) = ProviderHandshake::open(protocol, next_epoch(), bindings, keys)
        .map_err(RuntimeError::before_effect)?;
    let id = Uuid::new_v4();
    let mut state = carrier.provider().lock().map_err(|_| denied("provider state unavailable"))?;
    if !carrier.live() || !matches!(*state, Some(Attachment::Spent)) {
        return Err(denied("the provider connection ended"));
    }
    *state = Some(Attachment::Pending(Box::new(Pending {
        id,
        protocol,
        handshake,
        deadline: Instant::now() + PROOF_TIMEOUT,
        binding,
        route_generation,
        session_epoch,
    })));
    serde_json::to_value(BeginProviderAttachmentOutput {
        attachment_id: id.to_string(),
        challenge: wire::encode_bytes(&challenge),
    })
    .map_err(|error| RuntimeError::before_effect(error.into()))
}

async fn complete(ctx: &BackendContext<'_>, carrier: &Arc<DecisionCarrier>, args: &Value) -> Result<Value, RuntimeError> {
    let input: CompleteProviderAttachmentInput = parse(args)?;
    // The challenge is consumed by this one answer, whatever it says.
    let pending = {
        let mut state = carrier.provider().lock().map_err(|_| denied("provider state unavailable"))?;
        match state.replace(Attachment::Spent) {
            Some(Attachment::Pending(pending)) => *pending,
            other => {
                *state = other;
                return Err(denied("no provider challenge is pending on this connection"));
            }
        }
    };
    let Pending { id, protocol, mut handshake, deadline, binding, route_generation, session_epoch } = pending;
    if input.attachment_id != id.to_string() || Instant::now() > deadline || !carrier.live()
        || carrier.lease().generation() != route_generation
    {
        return Err(denied("the provider challenge is unknown or expired"));
    }
    let exporter = wire::parse_bytes(&input.exporter).ok()
        .filter(|exporter| exporter.len() == EXPORTER_BYTES)
        .ok_or_else(|| denied("the door exporter is malformed"))?;
    let proof = wire::parse_bytes(&input.proof).map_err(|_| denied("the provider proof is malformed"))?;
    let record = handshake.proof(&proof)
        .map_err(|_| denied("the provider proof does not answer this challenge under the identity's key"))?;
    let claims = ProofClaims::parse(protocol, &record.body).ok_or_else(|| denied("the provider proof is malformed"))?;
    if claims.exporter != exporter || claims.route_generation != route_generation
        || claims.session_epoch != session_epoch || claims.installation_id != binding.installation_id
        || claims.binding_revision != binding.binding_revision
    {
        return Err(denied("the provider proof is bound to another connection or binding"));
    }
    let _publication = BINDING_PUBLICATION.lock().await;
    // A revocation or replacement since the challenge wins.
    if trusted_binding(ctx, protocol).await? != binding {
        return Err(denied("the provider binding changed"));
    }
    // The connector's proven pair is merged durably before anything is said back.
    let mut reply = Map::new();
    let (floors, current) = match claims.floors {
        Some((local, remote)) => {
            let stored = reconcile(ctx, &binding, local, remote, false).await?;
            let merged = (stored.local_floor, stored.remote_floor);
            reply.extend(object(json!({
                "local_floor": merged.0.to_string(),
                "remote_floor": merged.1.to_string(),
            })));
            (Some(merged), merged == (local, remote))
        }
        None => (None, true),
    };
    // The mount reads its own connection back from the attachment.
    if protocol == Subprotocol::Mount {
        reply.insert("exporter".into(), Value::String(wire::encode_bytes(&exporter)));
    }
    let (channel, attached) = handshake.attach(reply).map_err(|error| RuntimeError::before_effect(error.into()))?;
    // Off, or consent given under a pair the bridge has since moved past,
    // only reconciles: no slot, no access, close after the exchange.
    // A mount holds no provider slot: each mount connection proves itself.
    let reserves = protocol != Subprotocol::Mount && current && claims.consent != Some(Consent::Off);
    let expect_ack = !current;
    {
        let mut slots = SLOTS.lock().map_err(|_| denied("provider slots unavailable"))?;
        slots.retain(|_, held| held.upgrade().is_some_and(|held| holds_slot(&held)));
        let key = (ctx.caller.principal_id.clone(), ctx.caller.session_id.clone(), protocol.provider().name());
        if reserves && let Some(held) = slots.get(&key).and_then(Weak::upgrade)
            && !Arc::ptr_eq(&held, carrier)
        {
            let mut state = held.provider().lock().map_err(|_| denied("provider state unavailable"))?;
            if matches!(&*state, Some(Attachment::Attached(old)) if old.binding == binding && old.floors == floors) {
                return Err(denied("another connection holds this provider role for the session"));
            }
            *state = Some(Attachment::Spent);
        }
        let mut state = carrier.provider().lock().map_err(|_| denied("provider state unavailable"))?;
        if !carrier.live() || !matches!(*state, Some(Attachment::Spent)) {
            return Err(denied("the provider connection ended"));
        }
        *state = Some(Attachment::Attached(Attached {
            id,
            protocol,
            channel,
            binding,
            consent: claims.consent,
            floors,
            reserves,
            expect_ack,
            generation: route_generation,
            stream: None,
            in_flight: None,
            fenced: false,
        }));
        if reserves {
            slots.insert(key, Arc::downgrade(carrier));
        }
    }
    serde_json::to_value(CompleteProviderAttachmentOutput {
        attached: wire::encode_bytes(&attached),
        expect_ack,
        close: !reserves,
    })
    .map_err(|error| RuntimeError::before_effect(error.into()))
}

/// The connector's one signed acknowledgement of the merged pair. Pending
/// clears in the binding only on that exact pair.
async fn acknowledge(ctx: &BackendContext<'_>, carrier: &Arc<DecisionCarrier>, args: &Value) -> Result<Value, RuntimeError> {
    let input: AcknowledgeProviderRevocationInput = parse(args)?;
    let bytes = wire::parse_bytes(&input.ack).map_err(|_| denied("the acknowledgement is malformed"))?;
    let (binding, pair) = {
        let mut state = carrier.provider().lock().map_err(|_| denied("provider state unavailable"))?;
        let Some(Attachment::Attached(attached)) = state.as_mut() else {
            return Err(denied("no provider attachment on this connection"));
        };
        if input.attachment_id != attached.id.to_string() || !attached.expect_ack || !carrier.live() {
            return Err(denied("no acknowledgement is expected on this connection"));
        }
        // One answer, whatever it says.
        attached.expect_ack = false;
        let record = attached.channel.receive(&bytes)
            .map_err(|_| denied("the acknowledgement is malformed or not signed by the identity"))?;
        let pair = (record.kind == Kind::Ack)
            .then(|| acknowledged_pair(&record.body))
            .flatten()
            .ok_or_else(|| denied("the acknowledgement is malformed"))?;
        if attached.floors != Some(pair) {
            return Err(denied("the acknowledgement names another revocation pair"));
        }
        (attached.binding.clone(), pair)
    };
    reconcile(ctx, &binding, pair.0, pair.1, true).await?;
    serde_json::to_value(AcknowledgeProviderRevocationOutput { acknowledged: true })
        .map_err(|error| RuntimeError::before_effect(error.into()))
}

fn acknowledged_pair(body: &Map<String, Value>) -> Option<(u64, u64)> {
    if body.len() != 2 {
        return None;
    }
    let text = |name: &str| body.get(name)?.as_str();
    Some((wire::parse_u64(text("local_floor")?).ok()?, wire::parse_u64(text("remote_floor")?).ok()?))
}

/// The durable merge or acknowledgement in the caller's own binding.
async fn reconcile(
    ctx: &BackendContext<'_>,
    binding: &Binding,
    local_floor: u64,
    remote_floor: u64,
    acknowledged: bool,
) -> Result<op_cozo_store::RevocationFloors, RuntimeError> {
    let store = ctx.runtime.identity_store().clone();
    let owner = crate::desktop_resources::owner(ctx.caller);
    let (installation, revision) = (binding.installation_id.clone(), binding.binding_revision);
    tokio::task::spawn_blocking(move || {
        store.reconcile_desktop_connector(&owner, &installation, revision, local_floor, remote_floor, acknowledged)
    })
    .await
    .map_err(|error| RuntimeError::before_effect(error.into()))?
    .map_err(|_| denied("the revocation pair could not be reconciled"))
}

// The provider stream (design §3). After attachment the door relays the
// channel's records over one bounded duplex stream bound to this
// attachment: each record as a 4-byte big-endian length and its bytes. The
// bridge reads, verifies and correlates every record here; the door only
// carries them, and nothing is buffered for a later connection.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

const FRAME_HEADER: usize = 4;
/// No exchange waits longer, whatever the originating deadline.
pub(crate) const EXCHANGE_LIMIT: Duration = Duration::from_secs(30);

/// The provider role a mounted carrier stream name carries, if any.
pub(crate) fn stream_protocol(stream: &str) -> Option<Subprotocol> {
    [Subprotocol::App, Subprotocol::Executor].into_iter().find(|protocol| protocol.stream() == Some(stream))
}

/// One bounded buffer per direction. Overflow closes; a closed pipe still
/// drains what the bridge queued before closing, then reads as ended.
pub(crate) struct Pipe {
    state: Mutex<PipeState>,
    changed: tokio::sync::Notify,
    waiter: Mutex<Option<fuser::PollHandle>>,
}

struct PipeState {
    outbound: VecDeque<u8>,
    inbound: Vec<u8>,
    capacity: usize,
    limit: usize,
    closed: bool,
}

impl Pipe {
    fn new(capacity: usize, limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PipeState { outbound: VecDeque::new(), inbound: Vec::new(), capacity, limit, closed: false }),
            changed: tokio::sync::Notify::new(),
            waiter: Mutex::new(None),
        })
    }

    fn wake(&self) {
        self.changed.notify_waiters();
        if let Ok(mut waiter) = self.waiter.lock()
            && let Some(handle) = waiter.take()
        {
            let _ = handle.notify();
        }
    }

    fn closed(&self) -> bool {
        self.state.lock().map_or(true, |state| state.closed)
    }

    pub(crate) fn close(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
            state.inbound.clear();
        }
        self.wake();
    }

    async fn ended(&self) {
        loop {
            let changed = self.changed.notified();
            if self.closed() {
                return;
            }
            changed.await;
        }
    }

    /// Queue one record for the door, or close on overflow.
    fn push(&self, record: &[u8]) -> bool {
        let queued = match self.state.lock() {
            Ok(mut state) if !state.closed => match u32::try_from(record.len()) {
                Ok(len) if state.outbound.len() + FRAME_HEADER + record.len() <= state.capacity => {
                    state.outbound.extend(len.to_be_bytes());
                    state.outbound.extend(record);
                    true
                }
                _ => {
                    state.closed = true;
                    false
                }
            },
            _ => false,
        };
        self.wake();
        queued
    }

    /// Take bytes from the door and return each complete record.
    fn accept(&self, input: &[u8]) -> std::io::Result<Vec<Vec<u8>>> {
        let refused = |reason: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidData, reason);
        let mut state = self.state.lock().map_err(|_| std::io::Error::other("provider stream poisoned"))?;
        if state.closed {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        if state.inbound.len() + input.len() > state.capacity {
            return Err(refused("the provider stream overflowed"));
        }
        state.inbound.extend_from_slice(input);
        let mut records = Vec::new();
        while state.inbound.len() >= FRAME_HEADER {
            let header = [state.inbound[0], state.inbound[1], state.inbound[2], state.inbound[3]];
            let len = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
            if len == 0 || len > state.limit {
                return Err(refused("a provider record is empty or over its limit"));
            }
            if state.inbound.len() < FRAME_HEADER + len {
                break;
            }
            records.push(state.inbound[FRAME_HEADER..FRAME_HEADER + len].to_vec());
            state.inbound.drain(..FRAME_HEADER + len);
        }
        Ok(records)
    }

    fn take(&self, output: &mut [u8]) -> std::io::Result<usize> {
        let mut state = self.state.lock().map_err(|_| std::io::Error::other("provider stream poisoned"))?;
        if output.is_empty() {
            return Ok(0);
        }
        if state.outbound.is_empty() {
            return if state.closed { Ok(0) } else { Err(std::io::ErrorKind::WouldBlock.into()) };
        }
        let count = output.len().min(state.outbound.len());
        for (slot, byte) in output.iter_mut().zip(state.outbound.drain(..count)) {
            *slot = byte;
        }
        Ok(count)
    }

    fn readiness(&self, events: u32) -> u32 {
        let Ok(state) = self.state.lock() else { return u32::from(libc::POLLERR as u16) };
        let mut ready = 0;
        if !state.outbound.is_empty() || state.closed {
            ready |= u32::from(libc::POLLIN as u16);
        }
        if state.closed {
            ready |= u32::from(libc::POLLHUP as u16);
        } else {
            ready |= u32::from(libc::POLLOUT as u16);
        }
        ready & (events | u32::from(libc::POLLHUP as u16))
    }
}

/// A verified acknowledgement of a pushed revocation, made durable off the
/// thread that received it.
pub(crate) struct Acknowledged {
    installation_id: String,
    binding_revision: u64,
    pair: (u64, u64),
}

type AckSink = Arc<dyn Fn(Acknowledged) + Send + Sync>;

/// The door's end of one attachment's records.
pub(crate) struct ProviderStream {
    carrier: Weak<DecisionCarrier>,
    attachment: Uuid,
    pipe: Arc<Pipe>,
    acknowledged: AckSink,
}

/// The one stream of the caller's attached provider in this role.
pub(crate) fn open_stream(
    runtime: &crate::runtime::Runtime,
    caller: &VerifiedCaller,
    protocol: Subprotocol,
    buffer_bytes: u64,
) -> Result<ProviderStream, &'static str> {
    let store = runtime.identity_store().clone();
    let owner = crate::desktop_resources::owner(caller);
    let handle = tokio::runtime::Handle::try_current().map_err(|_| "no runtime for the provider stream")?;
    let sink: AckSink = Arc::new(move |acked: Acknowledged| {
        let (store, owner) = (store.clone(), owner.clone());
        handle.spawn_blocking(move || {
            let (local, remote) = acked.pair;
            if store
                .reconcile_desktop_connector(&owner, &acked.installation_id, acked.binding_revision, local, remote, true)
                .is_err()
            {
                tracing::warn!("a verified revocation acknowledgement could not be recorded");
            }
        });
    });
    attach_stream(caller, protocol, buffer_bytes, sink)
}

fn attach_stream(
    caller: &VerifiedCaller,
    protocol: Subprotocol,
    buffer_bytes: u64,
    acknowledged: AckSink,
) -> Result<ProviderStream, &'static str> {
    let capacity = usize::try_from(buffer_bytes).map_err(|_| "the provider stream buffer is too large")?;
    if capacity < FRAME_HEADER + protocol.message_limit() {
        return Err("the provider stream buffer cannot hold one record");
    }
    let carrier = slot_carrier(caller, protocol).ok_or("no attached provider holds this role for the session")?;
    let mut state = carrier.provider().lock().map_err(|_| "provider state unavailable")?;
    let Some(Attachment::Attached(attached)) = state.as_mut() else {
        return Err("the provider attachment ended");
    };
    if !attached.reserves || attached.stream.is_some() || attached.protocol != protocol {
        return Err("this provider attachment has no stream to open");
    }
    let pipe = Pipe::new(capacity, protocol.message_limit());
    attached.stream = Some(pipe.clone());
    let attachment = attached.id;
    drop(state);
    Ok(ProviderStream { carrier: Arc::downgrade(&carrier), attachment, pipe, acknowledged })
}

impl ProviderStream {
    pub(crate) fn changed(&self) -> tokio::sync::futures::Notified<'_> {
        self.pipe.changed.notified()
    }

    pub(crate) async fn ended(&self) {
        self.pipe.ended().await;
    }

    /// The relay is gone: so is the attachment and its slot.
    fn end(&self) {
        self.pipe.close();
        if let Some(carrier) = self.carrier.upgrade()
            && let Ok(mut state) = carrier.provider().lock()
            && matches!(&*state, Some(Attachment::Attached(attached)) if attached.id == self.attachment)
        {
            *state = Some(Attachment::Spent);
        }
    }

    /// One complete record from the provider, verified before it means anything.
    fn inbound(&self, bytes: &[u8]) -> Result<(), ()> {
        let carrier = self.carrier.upgrade().ok_or(())?;
        let mut state = carrier.provider().lock().map_err(|_| ())?;
        let Some(Attachment::Attached(attached)) = state.as_mut() else { return Err(()) };
        if attached.id != self.attachment || !carrier.live() {
            return Err(());
        }
        let record = attached.channel.receive(bytes).map_err(|_| ())?;
        match record.kind {
            Kind::Result | Kind::Ready => {
                let waiting = attached.in_flight.as_mut().and_then(|flight| flight.waiting.take()).ok_or(())?;
                if waiting.reply_kind != record.kind || !echoes(&record.body, &waiting.correlation) {
                    return Err(());
                }
                let _ = waiting.reply.send(record.body);
                Ok(())
            }
            Kind::Ack => {
                let pair = acknowledged_pair(&record.body).ok_or(())?;
                if !attached.expect_ack || attached.floors != Some(pair) {
                    return Err(());
                }
                attached.expect_ack = false;
                let acked = Acknowledged {
                    installation_id: attached.binding.installation_id.clone(),
                    binding_revision: attached.binding.binding_revision,
                    pair,
                };
                drop(state);
                (self.acknowledged)(acked);
                // The pushed revocation is settled; nothing more crosses here.
                self.pipe.close();
                Ok(())
            }
            // The connector withdrew locally: fence now. It reconciles its
            // pair when it next attaches.
            Kind::Revoke => {
                drop(state);
                self.end();
                Ok(())
            }
            _ => Err(()),
        }
    }
}

fn echoes(body: &Map<String, Value>, correlation: &Map<String, Value>) -> bool {
    correlation.iter().all(|(name, value)| body.get(name) == Some(value))
}

impl _3tched_fs::fuse_fs::BoundDuplexStream for ProviderStream {
    fn authorize(&self) -> std::io::Result<()> {
        match self.carrier.upgrade() {
            Some(carrier) if carrier.live() => Ok(()),
            _ => {
                self.pipe.close();
                Err(std::io::ErrorKind::ConnectionAborted.into())
            }
        }
    }

    fn read(&self, output: &mut [u8]) -> std::io::Result<usize> {
        self.pipe.take(output)
    }

    fn write(&self, input: &[u8]) -> std::io::Result<usize> {
        self.authorize()?;
        let records = self.pipe.accept(input).inspect_err(|_| self.end())?;
        for record in records {
            if self.inbound(&record).is_err() {
                self.end();
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the provider record was refused"));
            }
        }
        Ok(input.len())
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        self.end();
        Ok(())
    }

    fn abort(&self) {
        self.end();
    }

    fn poll(&self, events: u32, handle: Option<fuser::PollHandle>) -> std::io::Result<u32> {
        // Retain the handle before sampling, so a record queued in between wakes it.
        if let Some(handle) = handle {
            *self.pipe.waiter.lock().map_err(|_| std::io::Error::other("provider poll owner poisoned"))? = Some(handle);
        }
        Ok(self.pipe.readiness(events))
    }
}

impl Drop for ProviderStream {
    fn drop(&mut self) {
        self.end();
    }
}

// One live native operation per channel (design §2, §3). It is reserved
// without waiting before the runtime queue, bound to the attachment and
// its route generation, and released on every path.

struct InFlight {
    operation: Uuid,
    /// Reserved as an effect: egress needs control and read again.
    control: bool,
    waiting: Option<Waiting>,
}

struct Waiting {
    reply_kind: Kind,
    correlation: Map<String, Value>,
    reply: tokio::sync::oneshot::Sender<Map<String, Value>>,
}

struct Interrupt {
    requested: AtomicBool,
    notify: tokio::sync::Notify,
}

#[derive(Clone)]
struct Held {
    carrier: Weak<DecisionCarrier>,
    attachment: Uuid,
    interrupt: Arc<Interrupt>,
}

static RESERVED: LazyLock<Mutex<HashMap<Uuid, Held>>> = LazyLock::new(Default::default);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Busy,
    Unavailable,
}

/// Held for the operation's life; dropping it releases the channel.
pub(crate) struct Reservation {
    operation: Uuid,
}

pub(crate) fn reserve(
    caller: &VerifiedCaller,
    protocol: Subprotocol,
    control: bool,
    operation: Uuid,
) -> Result<Reservation, Refusal> {
    let carrier = slot_carrier(caller, protocol).ok_or(Refusal::Unavailable)?;
    let mut reserved = RESERVED.lock().map_err(|_| Refusal::Unavailable)?;
    if reserved.contains_key(&operation) {
        return Err(Refusal::Busy);
    }
    let mut state = carrier.provider().lock().map_err(|_| Refusal::Unavailable)?;
    let Some(Attachment::Attached(attached)) = state.as_mut() else { return Err(Refusal::Unavailable) };
    let consented = match attached.consent {
        None | Some(Consent::Control) => true,
        Some(Consent::Inspect) => !control,
        Some(Consent::Off) => false,
    };
    if !attached.reserves || !consented || attached.generation != carrier.lease().generation()
        || attached.stream.as_ref().is_none_or(|stream| stream.closed())
    {
        return Err(Refusal::Unavailable);
    }
    if attached.in_flight.is_some() {
        return Err(Refusal::Busy);
    }
    attached.in_flight = Some(InFlight { operation, control, waiting: None });
    reserved.insert(operation, Held {
        carrier: Arc::downgrade(&carrier),
        attachment: attached.id,
        interrupt: Arc::new(Interrupt { requested: AtomicBool::new(false), notify: tokio::sync::Notify::new() }),
    });
    Ok(Reservation { operation })
}

/// Whether a method declaring this capability needs the native app provider.
pub(crate) fn is_native(capability: Option<&str>) -> bool {
    matches!(
        capability,
        Some(crate::desktop_resources::NATIVE_CONTROL_CAPABILITY | crate::desktop_resources::NATIVE_READ_CAPABILITY)
    )
}

/// The entry check for a method that needs the native app provider: every
/// capability it needs from current grants, then the channel's one slot.
pub(crate) fn admit_native(
    caller: &VerifiedCaller,
    capability: Option<&str>,
    grants: &std::collections::HashSet<String>,
    operation: Uuid,
) -> Result<Option<Reservation>, RuntimeError> {
    let (control, primary) = match capability {
        Some(primary @ crate::desktop_resources::NATIVE_CONTROL_CAPABILITY) => (true, primary),
        Some(primary @ crate::desktop_resources::NATIVE_READ_CAPABILITY) => (false, primary),
        _ => return Ok(None),
    };
    if !op_plugins::state_plugins::media_player::grants_admit(primary, |held| grants.contains(held)) {
        return Err(RuntimeError::denied("denied"));
    }
    reserve(caller, Subprotocol::App, control, operation).map(Some).map_err(|refusal| match refusal {
        Refusal::Busy => RuntimeError::busy(),
        Refusal::Unavailable => RuntimeError::desktop_unavailable(),
    })
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let held = RESERVED.lock().ok().and_then(|mut reserved| reserved.remove(&self.operation));
        let Some(held) = held else { return };
        let Some(carrier) = held.carrier.upgrade() else { return };
        let Ok(mut state) = carrier.provider().lock() else { return };
        if let Some(Attachment::Attached(attached)) = state.as_mut()
            && attached.id == held.attachment
            && attached.in_flight.as_ref().is_some_and(|flight| flight.operation == self.operation)
            // Abandoned while the provider may be working on it.
            && attached.in_flight.take().is_some_and(|flight| flight.waiting.is_some())
        {
            retire(attached, self.operation);
        }
    }
}

/// After possible dispatch nothing on this channel can be trusted to
/// correlate: cancel the operation and close the channel. A late reply has
/// nowhere to land.
fn retire(attached: &mut Attached, operation: Uuid) {
    attached.reserves = false;
    if let Some(flight) = attached.in_flight.as_mut() {
        flight.waiting = None;
    }
    let body = object(json!({ "operation_id": operation.to_string() }));
    if let Some(stream) = &attached.stream {
        if let Ok(bytes) = attached.channel.send(Kind::Cancel, body) {
            stream.push(&bytes);
        }
        // A fenced connector still has its revocation to receive.
        if !attached.fenced {
            stream.close();
        }
    }
}

/// The operation's caller stopped waiting: interrupt its exchange.
pub(crate) fn cancel(operation: Uuid) -> bool {
    let Some(held) = RESERVED.lock().ok().and_then(|reserved| reserved.get(&operation).cloned()) else {
        return false;
    };
    held.interrupt.requested.store(true, Ordering::Release);
    held.interrupt.notify.notify_one();
    true
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ExchangeError {
    /// Nothing was sent: the channel, attachment, generation or binding is gone.
    Unavailable,
    /// Interrupted before anything was sent.
    Cancelled,
    /// Current grants no longer admit the operation; nothing was sent.
    Denied,
    /// The record may have reached the provider; its effect is unknown.
    OutcomeUnknown,
}

/// What every operation record carries and its reply must echo.
pub(crate) struct Correlation {
    pub(crate) binding_revision: u64,
    pub(crate) deadline_ms: u64,
    pub(crate) seal: String,
}

/// Send one operation record for a reserved operation and wait for its one
/// matching reply, at most until the earlier of `deadline` and
/// [`EXCHANGE_LIMIT`]. Cancellation, loss of the relay, the attachment or
/// the route generation interrupt the wait.
pub(crate) async fn exchange(
    operation: Uuid,
    kind: Kind,
    correlation: Correlation,
    grants: std::collections::HashSet<String>,
    payload: Value,
    deadline: Instant,
) -> Result<Map<String, Value>, ExchangeError> {
    let held = RESERVED.lock().ok()
        .and_then(|reserved| reserved.get(&operation).cloned())
        .ok_or(ExchangeError::Unavailable)?;
    let carrier = held.carrier.upgrade().ok_or(ExchangeError::Unavailable)?;
    let correlated = object(json!({
        "operation_id": operation.to_string(),
        "binding_revision": correlation.binding_revision.to_string(),
        "deadline_ms": correlation.deadline_ms.to_string(),
        "seal": correlation.seal,
    }));
    let (reply, stream) = {
        let mut state = carrier.provider().lock().map_err(|_| ExchangeError::Unavailable)?;
        let Some(Attachment::Attached(attached)) = state.as_mut() else { return Err(ExchangeError::Unavailable) };
        let reply_kind = match (attached.protocol, kind) {
            (Subprotocol::App, Kind::Request) | (Subprotocol::Executor, Kind::Inspect | Kind::Release) => Kind::Result,
            (Subprotocol::Executor, Kind::Prepare) => Kind::Ready,
            _ => return Err(ExchangeError::Unavailable),
        };
        if attached.id != held.attachment || !attached.reserves || !carrier.live()
            || attached.generation != carrier.lease().generation()
            || correlation.binding_revision != attached.binding.binding_revision
            || !attached.in_flight.as_ref().is_some_and(|flight| flight.operation == operation && flight.waiting.is_none())
        {
            return Err(ExchangeError::Unavailable);
        }
        if held.interrupt.requested.load(Ordering::Acquire) {
            return Err(ExchangeError::Cancelled);
        }
        // Rechecked immediately before egress, from grants read for it.
        let control = attached.in_flight.as_ref().is_some_and(|flight| flight.control);
        let primary = if control {
            crate::desktop_resources::NATIVE_CONTROL_CAPABILITY
        } else {
            crate::desktop_resources::NATIVE_READ_CAPABILITY
        };
        if !op_plugins::state_plugins::media_player::grants_admit(primary, |held| grants.contains(held)) {
            return Err(ExchangeError::Denied);
        }
        let stream = attached.stream.clone().ok_or(ExchangeError::Unavailable)?;
        let mut body = correlated.clone();
        if attached.protocol == Subprotocol::App && kind == Kind::Request {
            body.insert("control".into(), Value::Bool(attached.consent == Some(Consent::Control)
                && grants.contains(crate::desktop_resources::NATIVE_CONTROL_CAPABILITY)));
        }
        body.insert("payload".into(), payload);
        let bytes = attached.channel.send(kind, body).map_err(|_| ExchangeError::Unavailable)?;
        if !stream.push(&bytes) {
            attached.reserves = false;
            return Err(ExchangeError::Unavailable);
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        if let Some(flight) = attached.in_flight.as_mut() {
            flight.waiting = Some(Waiting { reply_kind, correlation: correlated, reply: sender });
        }
        (receiver, stream)
    };
    let lease = carrier.lease().clone();
    drop(carrier);
    let limit = deadline.min(Instant::now() + EXCHANGE_LIMIT);
    let outcome = tokio::select! {
        biased;
        reply = reply => reply.map_err(|_| ExchangeError::OutcomeUnknown),
        () = held.interrupt.notify.notified() => Err(ExchangeError::OutcomeUnknown),
        () = tokio::time::sleep_until(limit.into()) => Err(ExchangeError::OutcomeUnknown),
        () = stream.ended() => Err(ExchangeError::OutcomeUnknown),
        () = crate::runtime_fuse::lease_ended(lease) => Err(ExchangeError::OutcomeUnknown),
    };
    if outcome.is_err()
        && let Some(carrier) = held.carrier.upgrade()
        && let Ok(mut state) = carrier.provider().lock()
        && let Some(Attachment::Attached(attached)) = state.as_mut()
        && attached.id == held.attachment
    {
        retire(attached, operation);
    }
    outcome
}

// The player operations (design §4, §8). An admitted, reserved operation
// goes to the connector's pinned agent; the bridge validates the answer
// against the sealed contract and decides the receipt itself. A read never
// has an uncertain outcome; an effect whose reply is lost or malformed does.

pub(crate) fn is_player_method(plugin: &str, method: &str) -> bool {
    plugin == op_plugins::state_plugins::media_player::PLUGIN
        && matches!(method, "list" | "status" | "pause" | "play" | "raise" | "launch")
}

fn is_player_effect(method: &str) -> bool {
    matches!(method, "pause" | "play" | "raise" | "launch")
}

fn outcome_unknown() -> RuntimeError {
    RuntimeError::unknown(anyhow::anyhow!("outcome_unknown"))
}

fn player_error(code: &str) -> RuntimeError {
    RuntimeError::unsupported_before_effect(code.to_owned())
}

pub(crate) async fn player(ctx: &BackendContext<'_>, method: &str, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    // The same installation binding as admitted, read now.
    let resources = crate::desktop_resources::read_own(ctx.runtime.identity_store().clone(), ctx.caller)
        .await
        .map_err(RuntimeError::before_effect)?;
    let binding_revision = resources
        .role(DesktopRole::Connector)
        .map(|(_, binding)| binding.binding_revision)
        .ok_or_else(|| player_error("desktop_unavailable"))?;
    let grants = ctx.runtime.current_grants(ctx.caller).await?;
    let control_at_dispatch = grants.contains(crate::desktop_resources::NATIVE_CONTROL_CAPABILITY)
        && live_consent(ctx.caller) == Some(Consent::Control);
    let deadline_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
        .saturating_add(EXCHANGE_LIMIT.as_millis() as u64);
    let correlation = Correlation { binding_revision, deadline_ms, seal: ctx.resolved.schema_hash.clone() };
    let payload = json!({ "method": method, "input": args });
    let reply = exchange(ctx.operation_id, Kind::Request, correlation, grants, payload, Instant::now() + EXCHANGE_LIMIT)
        .await
        .map_err(|error| match error {
            ExchangeError::Denied => RuntimeError::denied("denied"),
            ExchangeError::Cancelled => RuntimeError::cancelled("cancelled"),
            ExchangeError::OutcomeUnknown if is_player_effect(method) => outcome_unknown(),
            // Nothing was sent, or a read: no effect to be uncertain about.
            ExchangeError::Unavailable | ExchangeError::OutcomeUnknown => player_error("desktop_unavailable"),
        })?;
    let mut result = read_outcome(ctx.declaration, method, args, &reply).map_err(|code| match code {
        "outcome_unknown" => outcome_unknown(),
        code => player_error(code),
    })?;
    // Older connectors do not understand the signed per-request ceiling.
    // Enforce it at the disclosure boundary as well, using current grants.
    if matches!(method, "list" | "status") {
        let current = ctx.runtime.current_grants(ctx.caller).await?;
        if !current.contains(crate::desktop_resources::NATIVE_READ_CAPABILITY) {
            return Err(RuntimeError::denied("native read grant revoked"));
        }
        if !control_at_dispatch || !current.contains(crate::desktop_resources::NATIVE_CONTROL_CAPABILITY)
            || live_consent(ctx.caller) != Some(Consent::Control)
        {
            if let Some(choices) = result.get_mut("choices").and_then(Value::as_array_mut) {
                choices.retain_mut(|choice| {
                    if choice["target"]["kind"] != "instance" { return false; }
                    let Some(actions) = choice["actions"].as_array_mut() else { return false };
                    actions.retain(|action| action == "status");
                    !actions.is_empty()
                });
            } else if method == "status" {
                for flag in ["can_control", "can_play", "can_pause", "can_raise"] {
                    result[flag] = Value::Bool(false);
                }
            }
        }
    }
    Ok(BackendOutcome {
        result,
        state: BackendStateUpdate::Unchanged,
        scope: ctx.caller.private_scope(),
        additional: Vec::new(),
        guard: None,
    })
}

/// The provider's answer as the sealed contract admits it, or the closed
/// code that the receipt reports.
fn read_outcome(
    declaration: &op_state_store::MethodDecl,
    method: &str,
    args: &Value,
    reply: &Map<String, Value>,
) -> Result<Value, &'static str> {
    use op_plugins::state_plugins::media_player::{
        LaunchOutput, ListOutput, PlaybackOutput, PlayerErrorCode as Code, PlayerState, RaiseOutput,
    };
    const REJECTED: &str = "provider_rejected";
    let effect = is_player_effect(method);
    // After possible dispatch, an answer that cannot be read leaves the
    // effect unknown; a read's is simply rejected.
    let unreadable = if effect { "outcome_unknown" } else { REJECTED };
    let outcome = reply.get("outcome").and_then(Value::as_object).filter(|outcome| outcome.len() == 1).ok_or(unreadable)?;
    if let Some(code) = outcome.get("error") {
        let code: Code = serde_json::from_value(code.clone()).map_err(|_| unreadable)?;
        return Err(match code {
            Code::InvalidInput => "invalid_input",
            Code::Denied => "denied",
            Code::DesktopUnavailable => "desktop_unavailable",
            Code::Busy => "busy",
            Code::Unsupported => "unsupported",
            Code::NoActiveInstance => "no_active_instance",
            Code::AmbiguousTarget => "ambiguous_target",
            Code::StaleTarget => "stale_target",
            Code::TooManyChoices => "too_many_choices",
            Code::ProviderRejected => REJECTED,
            Code::OutcomeUnknown if effect => "outcome_unknown",
            // A read's uncertainty is not a reportable outcome.
            Code::OutcomeUnknown => REJECTED,
        });
    }
    let output = outcome.get("ok").cloned().ok_or(unreadable)?;
    crate::method_contract_admission::validate_admitted_output(declaration, &output).map_err(|_| unreadable)?;
    let asked = |instance: &Value| Some(instance) == args.get("instance");
    let admitted = match method {
        "list" => serde_json::from_value::<ListOutput>(output.clone()).ok().is_some_and(|list| list.validate().is_ok()),
        // The state of exactly the instance asked about.
        "status" => serde_json::from_value::<PlayerState>(output.clone()).ok()
            .is_some_and(|state| state.validate().is_ok() && asked(&output["instance"])),
        "pause" | "play" => serde_json::from_value::<PlaybackOutput>(output.clone()).ok()
            .is_some_and(|played| played.observed.validate().is_ok() && asked(&output["observed"]["instance"])),
        "raise" => serde_json::from_value::<RaiseOutput>(output.clone()).is_ok() && asked(&output["instance"]),
        "launch" => serde_json::from_value::<LaunchOutput>(output.clone()).is_ok(),
        _ => false,
    };
    if !admitted {
        return Err(unreadable);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys() -> (Keys, Keys) {
        let bridge = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let provider = ed25519_dalek::SigningKey::from_bytes(&[12; 32]);
        (
            Keys::new(Signer::from_key(bridge.clone()), provider.verifying_key()),
            Keys::new(Signer::from_key(provider), bridge.verifying_key()),
        )
    }

    #[test]
    fn a_proof_answers_only_this_challenge_and_only_once() {
        let challenge = [9u8; CHALLENGE_BYTES];
        let (bridge_keys, connector_keys) = test_keys();
        let (mut bridge, opening) =
            ProviderHandshake::with_challenge(Subprotocol::App, 11, challenge, Map::new(), bridge_keys).unwrap();
        let mut connector = Channel::provider(Subprotocol::App, connector_keys);
        let received = connector.receive(&opening).unwrap();
        assert_eq!(received.body["challenge"], wire::encode_bytes(&challenge));
        let answer = |connector: &mut Channel, echoed: &[u8]| {
            connector
                .clone()
                .send(
                    Kind::Proof,
                    object(json!({"challenge": wire::encode_bytes(echoed)})),
                )
                .unwrap()
        };
        // Another channel's challenge is refused and consumes nothing.
        assert!(bridge.proof(&answer(&mut connector, &[8; CHALLENGE_BYTES])).is_err());
        // So is a proof under any key but the identity's.
        let other = ed25519_dalek::SigningKey::from_bytes(&[13; 32]);
        let bridge_key = ed25519_dalek::SigningKey::from_bytes(&[11; 32]).verifying_key();
        let mut stranger = Channel::provider(Subprotocol::App, Keys::new(Signer::from_key(other), bridge_key));
        stranger.receive(&opening).unwrap();
        assert!(bridge.proof(&answer(&mut stranger, &challenge)).is_err());
        let proof = answer(&mut connector, &challenge);
        let record = bridge.proof(&proof).unwrap();
        assert_eq!(record.kind, Kind::Proof);
        assert!(!record.body.contains_key("signature"));
        // The same proof cannot be accepted twice.
        assert!(bridge.proof(&proof).is_err());
        let (_, attached) = bridge.attach(Map::new()).unwrap();
        connector.send(Kind::Proof, object(json!({}))).unwrap();
        assert_eq!(connector.receive(&attached).unwrap().kind, Kind::Attached);
    }

    #[test]
    fn challenges_are_fresh() {
        let (first, _) = ProviderHandshake::open(Subprotocol::Executor, 1, Map::new(), test_keys().0).unwrap();
        let (second, _) = ProviderHandshake::open(Subprotocol::Executor, 1, Map::new(), test_keys().0).unwrap();
        assert_ne!(first.challenge, second.challenge);
    }

    #[test]
    fn a_signed_proof_binds_the_door_exporter_and_role() {
        let challenge = [5u8; CHALLENGE_BYTES];
        let bindings = object(json!({"role": "executor", "route_generation": "4", "session_epoch": "e"}));
        let (bridge_keys, executor_keys) = test_keys();
        let (mut bridge, opening) =
            ProviderHandshake::with_challenge(Subprotocol::Executor, 3, challenge, bindings, bridge_keys).unwrap();
        let mut executor = Channel::provider(Subprotocol::Executor, executor_keys);
        executor.receive(&opening).unwrap();
        let body = object(json!({
            "challenge": wire::encode_bytes(&challenge), "role": "executor",
            "exporter": wire::encode_bytes(&[2u8; EXPORTER_BYTES]), "route_generation": "4",
            "session_epoch": "e", "installation_id": "inst", "binding_revision": "9",
        }));
        let record = bridge.proof(&executor.send(Kind::Proof, body).unwrap()).unwrap();
        let claims = ProofClaims::parse(Subprotocol::Executor, &record.body).unwrap();
        assert_eq!(claims.exporter, [2u8; EXPORTER_BYTES]);
        assert_eq!((claims.route_generation, claims.binding_revision), (4, 9));
        // Never one role's proof for the other, and never a partial one.
        let mut connector = record.body.clone();
        connector.insert("role".into(), json!("connector"));
        assert!(ProofClaims::parse(Subprotocol::Executor, &connector).is_none());
        assert!(ProofClaims::parse(Subprotocol::App, &record.body).is_none());
        let mut short = record.body.clone();
        short.remove("installation_id");
        assert!(ProofClaims::parse(Subprotocol::Executor, &short).is_none());
    }

    #[test]
    fn only_a_sealed_answer_becomes_a_player_result() {
        let schema = op_plugins::state_plugins::media_player::media_player_schema();
        let (list, status) = (&schema.methods["list"], &schema.methods["status"]);
        let id = Uuid::new_v4().to_string();
        let instance = json!({"kind": "instance", "id": id});
        let reply = |outcome: Value| object(json!({ "outcome": outcome }));
        let listed = json!({"choices": [{"label": "Player", "target": instance, "actions": ["status"]}]});
        assert_eq!(read_outcome(list, "list", &json!({}), &reply(json!({"ok": listed}))), Ok(listed));
        assert_eq!(read_outcome(list, "list", &json!({}), &reply(json!({"error": "stale_target"}))), Err("stale_target"));
        assert_eq!(read_outcome(list, "list", &json!({}), &reply(json!({"error": "outcome_unknown"}))), Err("provider_rejected"));
        assert_eq!(read_outcome(list, "list", &json!({}), &reply(json!({"error": "org.freedesktop.DBus.Error"}))), Err("provider_rejected"));
        let extra = json!({"choices": [{"label": "Player", "target": instance, "actions": ["status"], "exec": "x"}]});
        assert_eq!(read_outcome(list, "list", &json!({}), &reply(json!({"ok": extra}))), Err("provider_rejected"));
        let state = |id: &str| json!({"instance": {"kind": "instance", "id": id}, "playback": "playing",
            "can_control": true, "can_play": true, "can_pause": true, "can_raise": false});
        let asked = json!({"instance": instance});
        assert!(read_outcome(status, "status", &asked, &reply(json!({"ok": state(&id)}))).is_ok());
        // Another instance's state, or effect flags without control, is refused.
        let other = Uuid::new_v4().to_string();
        assert_eq!(read_outcome(status, "status", &asked, &reply(json!({"ok": state(&other)}))), Err("provider_rejected"));
        let mut uncontrolled = state(&id);
        uncontrolled["can_control"] = json!(false);
        assert_eq!(read_outcome(status, "status", &asked, &reply(json!({"ok": uncontrolled}))), Err("provider_rejected"));
        // An effect's answer: accepted, refused, or unknown when unreadable.
        let pause = &schema.methods["pause"];
        let accepted = json!({"disposition": "accepted", "observed": state(&id)});
        assert!(read_outcome(pause, "pause", &asked, &reply(json!({"ok": accepted}))).is_ok());
        assert_eq!(read_outcome(pause, "pause", &asked, &reply(json!({"error": "provider_rejected"}))), Err("provider_rejected"));
        assert_eq!(read_outcome(pause, "pause", &asked, &reply(json!({"error": "outcome_unknown"}))), Err("outcome_unknown"));
        assert_eq!(read_outcome(pause, "pause", &asked, &reply(json!({"ok": {"disposition": "toggled"}}))), Err("outcome_unknown"));
        assert_eq!(read_outcome(pause, "pause", &asked, &reply(json!({"stray": 1}))), Err("outcome_unknown"));
        let raised = json!({"instance": instance, "disposition": "accepted", "activation": "observed"});
        assert!(read_outcome(&schema.methods["raise"], "raise", &asked, &reply(json!({"ok": raised}))).is_ok());
    }

    #[test]
    fn a_role_binding_names_only_a_perspective_key() {
        let caller = crate::runtime::caller_fixture();
        for verifier in ["ed25519:executor", "perspective", "", "rsa:key"] {
            let binding = Binding { installation_id: "inst".into(), binding_revision: 1, verifier: verifier.into() };
            assert!(role_keys(&caller, &binding).is_err());
        }
    }

    mod live {
        use super::*;
        use _3tched_fs::fuse_fs::BoundDuplexStream as _;

        fn caller() -> VerifiedCaller {
            let mut caller = crate::runtime::caller_fixture();
            caller.session_id = Uuid::new_v4().to_string();
            caller
        }

        /// An attached app connector on a live carrier, holding the slot,
        /// with its relay open. Returns the connector's own channel end.
        fn attach(
            caller: &VerifiedCaller,
            consent: Consent,
            acked: Arc<Mutex<Vec<(u64, u64)>>>,
        ) -> (Arc<DecisionCarrier>, ProviderStream, Channel) {
            let routes: &'static crate::browser_route_generation::Registry =
                Box::leak(Box::new(crate::browser_route_generation::Registry::new()));
            let fingerprint = crate::browser_route_generation::ExactBindingFingerprint::from_bytes([1; 32]);
            let lease = routes.replace(&caller.session_id, fingerprint, i64::MAX).unwrap();
            let carrier = DecisionCarrier::new(caller, lease);
            let (bridge_keys, connector_keys) = test_keys();
            let (mut handshake, opening) =
                ProviderHandshake::with_challenge(Subprotocol::App, 31, [4; CHALLENGE_BYTES], Map::new(), bridge_keys).unwrap();
            let mut connector = Channel::provider(Subprotocol::App, connector_keys);
            connector.receive(&opening).unwrap();
            let proof = connector.send(Kind::Proof, object(json!({
                "challenge": wire::encode_bytes(&[4; CHALLENGE_BYTES]),
            }))).unwrap();
            handshake.proof(&proof).unwrap();
            let (channel, attached) = handshake.attach(Map::new()).unwrap();
            connector.receive(&attached).unwrap();
            *carrier.provider().lock().unwrap() = Some(Attachment::Attached(Attached {
                id: Uuid::new_v4(),
                protocol: Subprotocol::App,
                channel,
                binding: Binding { installation_id: "inst".into(), binding_revision: 9, verifier: "perspective:test".into() },
                consent: Some(consent),
                floors: Some((1, 1)),
                reserves: true,
                expect_ack: false,
                generation: carrier.lease().generation(),
                stream: None,
                in_flight: None,
                fenced: false,
            }));
            SLOTS.lock().unwrap().insert(slot_key(caller, Subprotocol::App), Arc::downgrade(&carrier));
            let sink: AckSink = Arc::new(move |acknowledged: Acknowledged| acked.lock().unwrap().push(acknowledged.pair));
            let stream = attach_stream(caller, Subprotocol::App, 512 * 1024, sink).unwrap();
            (carrier, stream, connector)
        }

        fn sent(stream: &ProviderStream) -> Vec<u8> {
            let mut header = [0; FRAME_HEADER];
            assert_eq!(stream.read(&mut header).unwrap(), FRAME_HEADER);
            let mut record = vec![0; u32::from_be_bytes(header) as usize];
            assert_eq!(stream.read(&mut record).unwrap(), record.len());
            record
        }

        fn signed(connector: &mut Channel, kind: Kind, body: Map<String, Value>) -> Vec<u8> {
            let bytes = connector.send(kind, body).unwrap();
            let mut framed = (bytes.len() as u32).to_be_bytes().to_vec();
            framed.extend(bytes);
            framed
        }

        /// Until the bridge has queued a record for the door.
        async fn queued(stream: &ProviderStream) {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let changed = stream.changed();
                    if stream.pipe.readiness(u32::from(libc::POLLIN as u16)) != 0 {
                        return;
                    }
                    changed.await;
                }
            })
            .await
            .unwrap();
        }

        fn granted() -> std::collections::HashSet<String> {
            [crate::desktop_resources::NATIVE_READ_CAPABILITY, crate::desktop_resources::NATIVE_CONTROL_CAPABILITY]
                .into_iter()
                .map(str::to_owned)
                .collect()
        }

        #[tokio::test]
        async fn egress_rechecks_both_grants() {
            let caller = caller();
            let (_carrier, stream, _) = attach(&caller, Consent::Control, Default::default());
            let operation = Uuid::new_v4();
            let _reservation = reserve(&caller, Subprotocol::App, true, operation).unwrap();
            let control_only = [crate::desktop_resources::NATIVE_CONTROL_CAPABILITY.to_owned()].into_iter().collect();
            assert_eq!(
                exchange(operation, Kind::Request, correlation(), control_only, json!({}), Instant::now() + Duration::from_secs(1)).await,
                Err(ExchangeError::Denied),
            );
            assert!(matches!(stream.read(&mut [0; 8]), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock));
        }

        #[test]
        fn admission_needs_both_grants_for_an_effect() {
            let caller = caller();
            let (_carrier, _stream, _) = attach(&caller, Consent::Control, Default::default());
            let read_only: std::collections::HashSet<String> =
                [crate::desktop_resources::NATIVE_READ_CAPABILITY.to_owned()].into_iter().collect();
            let control = Some(crate::desktop_resources::NATIVE_CONTROL_CAPABILITY);
            assert!(admit_native(&caller, control, &read_only, Uuid::new_v4()).is_err());
            assert!(admit_native(&caller, Some("cap.desktop.stream.view@v1"), &granted(), Uuid::new_v4()).unwrap().is_none());
            assert!(admit_native(&caller, control, &granted(), Uuid::new_v4()).unwrap().is_some());
        }

        fn correlation() -> Correlation {
            Correlation { binding_revision: 9, deadline_ms: 4_000_000_000_000, seal: "seal".into() }
        }

        #[test]
        fn a_second_simultaneous_call_is_busy_and_old_references_die_with_their_attachment() {
            let caller = caller();
            let (carrier, _stream, _) = attach(&caller, Consent::Control, Default::default());
            let first = reserve(&caller, Subprotocol::App, true, Uuid::new_v4()).unwrap();
            assert_eq!(reserve(&caller, Subprotocol::App, false, Uuid::new_v4()).err(), Some(Refusal::Busy));
            drop(first);
            let held = Uuid::new_v4();
            let _old = reserve(&caller, Subprotocol::App, true, held).unwrap();
            // A reconnection ends the old connection and attaches anew; the
            // old reservation cannot reach the new channel.
            carrier.end();
            let (_replacement, _new_stream, _) = attach(&caller, Consent::Inspect, Default::default());
            let outcome = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
                .block_on(exchange(held, Kind::Request, correlation(), granted(), json!({}), Instant::now() + Duration::from_secs(1)));
            assert_eq!(outcome, Err(ExchangeError::Unavailable));
            // Inspection consent never carries control.
            assert_eq!(reserve(&caller, Subprotocol::App, true, Uuid::new_v4()).err(), Some(Refusal::Unavailable));
            assert!(reserve(&caller, Subprotocol::App, false, Uuid::new_v4()).is_ok());
        }

        #[tokio::test]
        async fn one_signed_echoing_result_answers_one_request() {
            let caller = caller();
            let (_carrier, stream, mut connector) = attach(&caller, Consent::Control, Default::default());
            let operation = Uuid::new_v4();
            let reservation = reserve(&caller, Subprotocol::App, true, operation).unwrap();
            let pending = tokio::spawn(exchange(
                operation, Kind::Request, correlation(), granted(), json!({"op": "list"}), Instant::now() + Duration::from_secs(5),
            ));
            queued(&stream).await;
            let request = connector.receive(&sent(&stream)).unwrap();
            assert_eq!(request.kind, Kind::Request);
            assert_eq!(request.body["operation_id"], operation.to_string());
            let mut body = request.body.clone();
            body.remove("payload");
            body.insert("outcome".into(), json!({"players": []}));
            let framed = signed(&mut connector, Kind::Result, body.clone());
            // Records may arrive split across writes.
            let (head, tail) = framed.split_at(7);
            assert_eq!(stream.write(head).unwrap(), head.len());
            assert_eq!(stream.write(tail).unwrap(), tail.len());
            let result = pending.await.unwrap().unwrap();
            assert_eq!(result["outcome"], json!({"players": []}));
            // A second answer to the same request ends the channel.
            assert!(stream.write(&signed(&mut connector, Kind::Result, body)).is_err());
            assert!(live_consent(&caller).is_none());
            drop(reservation);
        }

        #[tokio::test]
        async fn a_stalled_exchange_ends_at_its_deadline_and_retires_the_channel() {
            let caller = caller();
            let (_carrier, stream, mut connector) = attach(&caller, Consent::Control, Default::default());
            let operation = Uuid::new_v4();
            let _reservation = reserve(&caller, Subprotocol::App, true, operation).unwrap();
            let outcome = exchange(operation, Kind::Request, correlation(), granted(), json!({}), Instant::now() + Duration::from_millis(30)).await;
            assert_eq!(outcome, Err(ExchangeError::OutcomeUnknown));
            assert_eq!(connector.receive(&sent(&stream)).unwrap().kind, Kind::Request);
            assert_eq!(connector.receive(&sent(&stream)).unwrap().kind, Kind::Cancel);
            assert_eq!(stream.read(&mut [0; 8]).unwrap(), 0);
            assert_eq!(reserve(&caller, Subprotocol::App, true, Uuid::new_v4()).err(), Some(Refusal::Unavailable));
        }

        #[tokio::test]
        async fn cancellation_interrupts_a_waiting_exchange() {
            let caller = caller();
            let (_carrier, stream, _) = attach(&caller, Consent::Control, Default::default());
            let early = Uuid::new_v4();
            let reservation = reserve(&caller, Subprotocol::App, true, early).unwrap();
            assert!(cancel(early));
            assert_eq!(
                exchange(early, Kind::Request, correlation(), granted(), json!({}), Instant::now() + Duration::from_secs(5)).await,
                Err(ExchangeError::Cancelled),
            );
            drop(reservation);
            let operation = Uuid::new_v4();
            let _reservation = reserve(&caller, Subprotocol::App, true, operation).unwrap();
            let pending = tokio::spawn(exchange(
                operation, Kind::Request, correlation(), granted(), json!({}), Instant::now() + Duration::from_secs(25),
            ));
            queued(&stream).await;
            assert!(cancel(operation));
            assert_eq!(pending.await.unwrap(), Err(ExchangeError::OutcomeUnknown));
        }

        #[test]
        fn a_backend_disable_fences_then_revokes_and_takes_one_acknowledgement() {
            let caller = caller();
            let acked = Arc::new(Mutex::new(Vec::new()));
            let (carrier, stream, mut connector) = attach(&caller, Consent::Control, acked.clone());
            assert_eq!(live_consent(&caller), Some(Consent::Control));
            let fenced = fence_connector(&caller).unwrap();
            assert!(Arc::ptr_eq(&fenced, &carrier));
            assert!(live_consent(&caller).is_none());
            assert_eq!(reserve(&caller, Subprotocol::App, false, Uuid::new_v4()).err(), Some(Refusal::Unavailable));
            revoke_connector(&fenced, (1, 2));
            let revoke = connector.receive(&sent(&stream)).unwrap();
            assert_eq!(revoke.kind, Kind::Revoke);
            assert_eq!(revoke.body["remote_floor"], "2");
            // An acknowledgement of another pair is refused and ends the relay.
            let wrong = signed(&mut connector.clone(), Kind::Ack, floor_fields((1, 1)));
            let ack = signed(&mut connector, Kind::Ack, floor_fields((1, 2)));
            assert_eq!(stream.write(&ack).unwrap(), ack.len());
            assert_eq!(*acked.lock().unwrap(), vec![(1, 2)]);
            assert_eq!(stream.read(&mut [0; 8]).unwrap(), 0);
            assert!(stream.write(&wrong).is_err());
        }

        fn floor_fields((local, remote): (u64, u64)) -> Map<String, Value> {
            object(json!({ "local_floor": local.to_string(), "remote_floor": remote.to_string() }))
        }

        #[test]
        fn dispatched_attachment_requires_exact_top_level_call_path_and_live_carrier() {
            let routes = crate::browser_route_generation::Registry::new();
            let base = caller();
            let lease = routes
                .replace(&base.session_id, crate::browser_route_generation::ExactBindingFingerprint::from_bytes([7; 32]), i64::MAX)
                .unwrap();
            let operation = Uuid::new_v4();
            let carrier = DecisionCarrier::new(&base, lease.clone());
            let mut bound = base.clone();
            bound.provider_attachment = Some(ProviderProof { operation, carrier: carrier.clone() });

            // Pre-admission requires an empty call path; dispatch rejects empty.
            assert!(require_carrier(&bound, operation).is_ok());
            assert!(require_dispatched_carrier(&bound, operation, BEGIN).is_err());

            // Dispatched top-level attachment call is accepted; pre-admission rejects non-empty.
            let dispatched = bound.clone().with_call_path(vec![(PLUGIN.into(), BEGIN.into())]);
            assert!(require_carrier(&dispatched, operation).is_err());
            assert!(require_dispatched_carrier(&dispatched, operation, BEGIN).is_ok());

            // Wrong method, wrong plugin, non-attachment method, or nested call path are all rejected.
            assert!(require_dispatched_carrier(&dispatched, operation, COMPLETE).is_err());
            let wrong_plugin = bound.clone().with_call_path(vec![("other".into(), BEGIN.into())]);
            assert!(require_dispatched_carrier(&wrong_plugin, operation, BEGIN).is_err());
            let nested = bound.clone().with_call_path(vec![
                ("outer".into(), "call".into()),
                (PLUGIN.into(), BEGIN.into()),
            ]);
            assert!(require_dispatched_carrier(&nested, operation, BEGIN).is_err());

            // Wrong operation ID, foreign caller, or ended carrier are rejected.
            assert!(require_dispatched_carrier(&dispatched, Uuid::new_v4(), BEGIN).is_err());
            let mut stranger = base.clone();
            stranger.session_id = Uuid::new_v4().to_string();
            let foreign = DecisionCarrier::new(&stranger, lease);
            let mut forged = dispatched.clone();
            forged.provider_attachment = Some(ProviderProof { operation, carrier: foreign });
            assert!(require_dispatched_carrier(&forged, operation, BEGIN).is_err());
            carrier.end();
            assert!(require_dispatched_carrier(&dispatched, operation, BEGIN).is_err());
        }

        #[test]
        fn frames_are_bounded_and_overflow_closes() {
            let pipe = Pipe::new(16, 8);
            assert!(pipe.accept(&[0, 0, 0, 9]).is_err());
            let pipe = Pipe::new(16, 8);
            assert_eq!(pipe.accept(&[0, 0, 0, 2, 7]).unwrap(), Vec::<Vec<u8>>::new());
            assert_eq!(pipe.accept(&[8, 0, 0, 0, 1, 9]).unwrap(), vec![vec![7, 8], vec![9]]);
            assert!(pipe.push(&[1; 12]));
            assert!(!pipe.push(&[1]));
            assert!(pipe.closed());
            let mut drained = [0; 32];
            assert_eq!(pipe.take(&mut drained).unwrap(), 16);
            assert_eq!(pipe.take(&mut drained).unwrap(), 0);
        }
    }
}
