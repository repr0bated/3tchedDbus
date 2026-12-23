//! The bridge end of the Linux provider channels (design §3). The bridge
//! opens each channel with its own fresh challenge and epoch, and accepts a
//! proof only as an answer to that exact challenge, once. Verifying the
//! proof's key and bindings is the caller's, against values it derived
//! itself; nothing in a record is trusted for them.

use op_linux_desktop::wire::{self, Channel, Kind, Record, Subprotocol, WireError};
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
    ) -> anyhow::Result<(Self, Vec<u8>)> {
        let mut challenge = [0u8; CHALLENGE_BYTES];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut challenge)
            .map_err(|_| anyhow::anyhow!("no secure randomness for a provider challenge"))?;
        Self::with_challenge(protocol, epoch, challenge, bindings)
    }

    fn with_challenge(
        protocol: Subprotocol,
        epoch: u64,
        challenge: [u8; CHALLENGE_BYTES],
        bindings: Map<String, Value>,
    ) -> anyhow::Result<(Self, Vec<u8>)> {
        let mut channel = Channel::bridge(protocol);
        let mut body = bindings;
        body.insert("challenge".into(), Value::String(wire::encode_bytes(&challenge)));
        body.insert("connection_epoch".into(), Value::String(epoch.to_string()));
        let bytes = channel.send(Kind::Challenge, body)?;
        Ok((Self { channel, challenge }, bytes))
    }

    /// The provider's proof, checked as the one answer to this challenge,
    /// with the exact bytes its signature must cover.
    pub(crate) fn proof(&mut self, bytes: &[u8]) -> Result<(Record, Vec<u8>), WireError> {
        let mut probe = self.channel.clone();
        let record = probe.receive(bytes)?;
        let echoed = match record.body.get("challenge") {
            Some(Value::String(text)) => wire::parse_bytes(text)?,
            _ => return Err(WireError::Shape),
        };
        if echoed != self.challenge || !matches!(record.body.get("signature"), Some(Value::String(_))) {
            return Err(WireError::Shape);
        }
        let input = probe.signing_input(probe.protocol().provider(), &record)?;
        self.channel = probe;
        Ok((record, input))
    }

    /// Completes the handshake once the caller verified the proof.
    pub(crate) fn attach(mut self) -> Result<(Channel, Vec<u8>), WireError> {
        let bytes = self.channel.send(Kind::Attached, Map::new())?;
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
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Instant;

use op_cozo_store::{BindingState, DesktopRole};
use op_linux_desktop::transport::{EXPORTER_BYTES, PROOF_TIMEOUT};
use op_plugins::state_plugins::browser_carrier::{
    BeginProviderAttachmentInput, BeginProviderAttachmentOutput, CompleteProviderAttachmentInput,
    CompleteProviderAttachmentOutput, ProviderSubprotocol,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::core::BackendStateUpdate;
use crate::runtime::{BackendContext, BackendOutcome, RuntimeError, VerifiedCaller};
use crate::ui_decision::DecisionCarrier;

pub(crate) const PLUGIN: &str = "browser_carrier";
pub(crate) const BEGIN: &str = "begin_provider_attachment";
pub(crate) const COMPLETE: &str = "complete_provider_attachment";
/// Root-owned public keys named by a role binding's `ed25519:<name>`
/// verifier, provisioned with the installation binding, never from a socket.
pub(crate) const VERIFIER_DIR: &str = "/etc/op-dbus/desktop-verifiers";

pub(crate) fn is_attachment(plugin: &str, method: &str) -> bool {
    plugin == PLUGIN && (method == BEGIN || method == COMPLETE)
}

/// Attached only by the mounted carrier paths, for exactly the call file's
/// own operation. Never deserialized, copied from a request or inherited.
#[derive(Clone)]
pub(crate) struct ProviderProof {
    pub(crate) operation: Uuid,
    pub(crate) carrier: Arc<DecisionCarrier>,
}

/// Reject before admission any attachment step that did not arrive on the
/// live connection it attaches.
pub(crate) fn require_carrier(caller: &VerifiedCaller, operation: Uuid) -> Result<Arc<DecisionCarrier>, RuntimeError> {
    let carrier = caller.provider_attachment.as_ref()
        .filter(|proof| proof.operation == operation && proof.carrier.live() && proof.carrier.same_caller(caller))
        .map(|proof| proof.carrier.clone());
    match carrier {
        Some(carrier) if caller.call_path().is_empty() => Ok(carrier),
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
    protocol: Subprotocol,
    channel: Channel,
    binding: Binding,
    consent: Option<Consent>,
    revocation_revision: Option<u64>,
    reserves: bool,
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
fn session_epoch(caller: &VerifiedCaller) -> String {
    let mut hash = Sha256::new();
    hash.update(b"3tched-provider-session-v1\0");
    hash.update(caller.session_id.as_bytes());
    hash.update([0]);
    hash.update(caller.session_genesis.as_bytes());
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

/// The pinned public key a binding's verifier names. The directory and the
/// file must be root-owned and not writable by anyone else.
fn verifying_key(reference: &str) -> anyhow::Result<ed25519_dalek::VerifyingKey> {
    use anyhow::Context as _;
    let name = reference.strip_prefix("ed25519:").context("the verifier is not an Ed25519 reference")?;
    anyhow::ensure!(
        !name.is_empty() && name.len() <= 128 && !name.starts_with('.')
            && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
        "invalid verifier name"
    );
    let directory = std::fs::symlink_metadata(VERIFIER_DIR)?;
    anyhow::ensure!(directory.is_dir() && directory.uid() == 0 && directory.mode() & 0o022 == 0,
        "the verifier directory is not root-owned");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(Path::new(VERIFIER_DIR).join(name))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
        "the verifier key is not root-owned");
    let mut text = String::new();
    file.take(256).read_to_string(&mut text)?;
    let key: [u8; 32] = wire::parse_bytes(text.strip_suffix('\n').unwrap_or(&text))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("the verifier key is not 32 bytes"))?;
    Ok(ed25519_dalek::VerifyingKey::from_bytes(&key)?)
}

/// What a proof must state, exactly: the challenge, its role, the exporter
/// of its own TLS connection, the bindings the bridge sent and, for the
/// connector, its consent and revocation revision.
struct ProofClaims {
    exporter: Vec<u8>,
    route_generation: u64,
    session_epoch: String,
    installation_id: String,
    binding_revision: u64,
    consent: Option<Consent>,
    revocation_revision: Option<u64>,
    signature: [u8; 64],
}

impl ProofClaims {
    fn parse(protocol: Subprotocol, body: &Map<String, Value>) -> Option<Self> {
        let app = matches!(protocol, Subprotocol::App);
        let mut fields = vec![
            "challenge", "role", "exporter", "route_generation", "session_epoch",
            "installation_id", "binding_revision", "signature",
        ];
        if app {
            fields.extend(["consent", "revocation_revision"]);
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
            installation_id: text("installation_id")?.to_owned(),
            binding_revision: wire::parse_u64(text("binding_revision")?).ok()?,
            consent: if app { Some(Consent::parse(text("consent")?)?) } else { None },
            revocation_revision: if app { Some(wire::parse_u64(text("revocation_revision")?).ok()?) } else { None },
            signature: wire::parse_bytes(text("signature")?).ok()?.try_into().ok()?,
        })
    }
}

/// `browser_carrier.begin_provider_attachment` and
/// `browser_carrier.complete_provider_attachment`.
pub(crate) async fn dispatch(ctx: &BackendContext<'_>, method: &str, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    let carrier = require_carrier(ctx.caller, ctx.operation_id)?;
    let result = match method {
        BEGIN => begin(ctx, &carrier, args).await?,
        COMPLETE => complete(ctx, &carrier, args).await?,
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
    };
    {
        let mut state = carrier.provider().lock().map_err(|_| denied("provider state unavailable"))?;
        if state.is_some() {
            return Err(denied("this connection already began a provider attachment"));
        }
        *state = Some(Attachment::Spent);
    }
    let binding = trusted_binding(ctx, protocol).await?;
    let route_generation = carrier.lease().generation();
    let session_epoch = session_epoch(ctx.caller);
    let bindings = object(json!({
        "role": protocol.provider().name(),
        "route_generation": route_generation.to_string(),
        "session_epoch": session_epoch,
    }));
    let (handshake, challenge) = ProviderHandshake::open(protocol, next_epoch(), bindings)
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
    let (record, signed) = handshake.proof(&proof).map_err(|_| denied("the provider proof does not answer this challenge"))?;
    let claims = ProofClaims::parse(protocol, &record.body).ok_or_else(|| denied("the provider proof is malformed"))?;
    if claims.exporter != exporter || claims.route_generation != route_generation
        || claims.session_epoch != session_epoch || claims.installation_id != binding.installation_id
        || claims.binding_revision != binding.binding_revision
    {
        return Err(denied("the provider proof is bound to another connection or binding"));
    }
    // A revocation or replacement since the challenge wins.
    if trusted_binding(ctx, protocol).await? != binding {
        return Err(denied("the provider binding changed"));
    }
    let key = verifying_key(&binding.verifier).map_err(|_| denied("the provider role verifier is unavailable"))?;
    key.verify_strict(&signed, &ed25519_dalek::Signature::from_bytes(&claims.signature))
        .map_err(|_| denied("the provider proof signature is invalid"))?;
    let (channel, attached) = handshake.attach().map_err(|error| RuntimeError::before_effect(error.into()))?;
    let reserves = claims.consent != Some(Consent::Off);
    {
        let mut slots = SLOTS.lock().map_err(|_| denied("provider slots unavailable"))?;
        slots.retain(|_, held| held.upgrade().is_some_and(|held| holds_slot(&held)));
        let key = (ctx.caller.principal_id.clone(), ctx.caller.session_id.clone(), protocol.provider().name());
        if reserves && slots.get(&key).and_then(Weak::upgrade).is_some_and(|held| !Arc::ptr_eq(&held, carrier)) {
            return Err(denied("another connection holds this provider role for the session"));
        }
        let mut state = carrier.provider().lock().map_err(|_| denied("provider state unavailable"))?;
        if !carrier.live() || !matches!(*state, Some(Attachment::Spent)) {
            return Err(denied("the provider connection ended"));
        }
        *state = Some(Attachment::Attached(Attached {
            protocol,
            channel,
            binding,
            consent: claims.consent,
            revocation_revision: claims.revocation_revision,
            reserves,
        }));
        if reserves {
            slots.insert(key, Arc::downgrade(carrier));
        }
    }
    serde_json::to_value(CompleteProviderAttachmentOutput { attached: wire::encode_bytes(&attached) })
        .map_err(|error| RuntimeError::before_effect(error.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proof_answers_only_this_challenge_and_only_once() {
        let challenge = [9u8; CHALLENGE_BYTES];
        let (mut bridge, opening) =
            ProviderHandshake::with_challenge(Subprotocol::App, 11, challenge, Map::new()).unwrap();
        let mut connector = Channel::provider(Subprotocol::App);
        let received = connector.receive(&opening).unwrap();
        assert_eq!(received.body["challenge"], wire::encode_bytes(&challenge));
        let answer = |connector: &mut Channel, echoed: &[u8]| {
            connector
                .clone()
                .send(
                    Kind::Proof,
                    object(json!({"challenge": wire::encode_bytes(echoed), "signature": wire::encode_bytes(&[1; 64])})),
                )
                .unwrap()
        };
        // Another channel's challenge is refused and consumes nothing.
        assert!(bridge.proof(&answer(&mut connector, &[8; CHALLENGE_BYTES])).is_err());
        let proof = answer(&mut connector, &challenge);
        let (record, input) = bridge.proof(&proof).unwrap();
        assert_eq!(record.kind, Kind::Proof);
        assert!(String::from_utf8(input).unwrap().starts_with(r#"["3tched.app.v1","connector","11","proof","1",{"challenge""#));
        // The same proof cannot be accepted twice.
        assert!(bridge.proof(&proof).is_err());
        let (_, attached) = bridge.attach().unwrap();
        connector.send(Kind::Proof, object(json!({}))).unwrap();
        assert_eq!(connector.receive(&attached).unwrap().kind, Kind::Attached);
    }

    #[test]
    fn challenges_are_fresh() {
        let (first, _) = ProviderHandshake::open(Subprotocol::Executor, 1, Map::new()).unwrap();
        let (second, _) = ProviderHandshake::open(Subprotocol::Executor, 1, Map::new()).unwrap();
        assert_ne!(first.challenge, second.challenge);
    }

    #[test]
    fn a_signed_proof_binds_the_door_exporter_and_role() {
        use ed25519_dalek::{Signer, SigningKey};
        let challenge = [5u8; CHALLENGE_BYTES];
        let bindings = object(json!({"role": "executor", "route_generation": "4", "session_epoch": "e"}));
        let (mut bridge, opening) =
            ProviderHandshake::with_challenge(Subprotocol::Executor, 3, challenge, bindings).unwrap();
        let mut executor = Channel::provider(Subprotocol::Executor);
        executor.receive(&opening).unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let body = object(json!({
            "challenge": wire::encode_bytes(&challenge), "role": "executor",
            "exporter": wire::encode_bytes(&[2u8; EXPORTER_BYTES]), "route_generation": "4",
            "session_epoch": "e", "installation_id": "inst", "binding_revision": "9",
        }));
        let sign = |signature: &[u8]| {
            let mut body = body.clone();
            body.insert("signature".into(), Value::String(wire::encode_bytes(signature)));
            executor.clone().send(Kind::Proof, body).unwrap()
        };
        // The signed bytes exclude the signature, so a probe yields them.
        let (_, input) = bridge.clone().proof(&sign(&[0; 64])).unwrap();
        let signature = key.sign(&input).to_bytes();
        let (record, signed) = bridge.proof(&sign(&signature)).unwrap();
        assert_eq!(signed, input);
        let claims = ProofClaims::parse(Subprotocol::Executor, &record.body).unwrap();
        assert_eq!(claims.exporter, [2u8; EXPORTER_BYTES]);
        assert_eq!((claims.route_generation, claims.binding_revision), (4, 9));
        key.verifying_key()
            .verify_strict(&signed, &ed25519_dalek::Signature::from_bytes(&claims.signature))
            .unwrap();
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
    fn verifier_names_cannot_leave_the_pinned_directory() {
        for reference in ["ed25519:../x", "ed25519:.hidden", "ed25519:", "rsa:key", "ed25519:a/b"] {
            assert!(verifying_key(reference).is_err());
        }
    }
}
