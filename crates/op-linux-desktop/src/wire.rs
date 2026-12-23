//! The provider wire records for `3tched.app.v1` and `3tched.executor.v1`
//! (design §3). One unfragmented binary message carries one UTF-8 JSON
//! object `{kind, seq, body}`. Every check here runs before a payload is
//! handled, and nothing is allocated for a message over its limit.
//!
//! On this wire 64-bit integers are canonical decimal strings and opaque
//! bytes are unpadded base64url; JSON numbers are not accepted at all, so a
//! value can never be rounded. Signed bytes are the RFC 8785 canonical form
//! of `[subprotocol, sender, connection_epoch, kind, seq, body]` with only
//! the outer `body.signature` removed. Every record is signed, over
//! `PKP1 || u32le(len) || those bytes`, with the sender's perspective key; a
//! received record is handed on only once it verifies, without its signature.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};

/// Deepest container nesting accepted, counting the outer object as 1.
pub const MAX_DEPTH: usize = 16;
/// Handshake, revocation and cancellation records, envelope included.
pub const CONTROL_LIMIT: usize = 4 * 1024;
/// Prefix of every record signature. The same perspective key also signs
/// ledger seals (`PKS1`); the prefix keeps the two apart.
pub const SIGNATURE_DOMAIN: &[u8; 4] = b"PKP1";

/// The bytes actually signed for a record: `PKP1 || u32le(len) || input`.
pub fn signed_message(input: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(8 + input.len());
    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(&(input.len() as u32).to_le_bytes());
    message.extend_from_slice(input);
    message
}

/// Signs this end's records: the bridge with the control plane's
/// perspective key, a provider with the identity's.
#[derive(Clone)]
pub struct Signer(Arc<dyn Fn(&[u8]) -> Option<[u8; 64]> + Send + Sync>);

impl Signer {
    pub fn new(sign: impl Fn(&[u8]) -> Option<[u8; 64]> + Send + Sync + 'static) -> Self {
        Self(Arc::new(sign))
    }

    pub fn from_key(key: SigningKey) -> Self {
        Self::new(move |message| Some(key.sign(message).to_bytes()))
    }
}

/// This end's signer and the one key its peer's records verify under.
/// There is no unsigned channel.
#[derive(Clone)]
pub struct Keys {
    signer: Signer,
    peer: VerifyingKey,
}

impl Keys {
    pub fn new(signer: Signer, peer: VerifyingKey) -> Self {
        Self { signer, peer }
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.debug_struct("Keys").field("peer", &self.peer).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subprotocol {
    App,
    Executor,
    /// The desktop's mount of its identity. Only its handshake uses these
    /// records, carried over gRPC; it is never negotiated on the provider socket.
    Mount,
}

impl Subprotocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::App => "3tched.app.v1",
            Self::Executor => "3tched.executor.v1",
            Self::Mount => "3tched.mount.v1",
        }
    }

    /// The exact provider-socket subprotocol negotiated, or nothing. The mount
    /// is never negotiated there.
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::App, Self::Executor].into_iter().find(|protocol| protocol.name() == name)
    }

    /// Largest complete message, envelope included.
    pub fn message_limit(self) -> usize {
        match self {
            Self::App => 64 * 1024,
            Self::Executor => 16 * 1024,
            Self::Mount => CONTROL_LIMIT,
        }
    }

    /// The mounted stream that carries this subprotocol's records between
    /// the door and the bridge once attached. The mount rides no mounted stream.
    pub fn stream(self) -> Option<&'static str> {
        match self {
            Self::App => Some("provider_app"),
            Self::Executor => Some("provider_executor"),
            Self::Mount => None,
        }
    }

    /// The provider end of this subprotocol.
    pub fn provider(self) -> Sender {
        match self {
            Self::App => Sender::Connector,
            Self::Executor => Sender::Executor,
            Self::Mount => Sender::Mount,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    Bridge,
    Connector,
    Executor,
    Mount,
}

impl Sender {
    pub fn name(self) -> &'static str {
        match self {
            Self::Bridge => "bridge",
            Self::Connector => "connector",
            Self::Executor => "executor",
            Self::Mount => "mount",
        }
    }
}

/// Closed record kinds. Which side may send each depends on the subprotocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Challenge,
    Proof,
    Attached,
    Revoke,
    Ack,
    Request,
    Inspect,
    Prepare,
    Ready,
    Release,
    Result,
    Cancel,
}

const KINDS: [(Kind, &str); 12] = [
    (Kind::Challenge, "challenge"),
    (Kind::Proof, "proof"),
    (Kind::Attached, "attached"),
    (Kind::Revoke, "revoke"),
    (Kind::Ack, "ack"),
    (Kind::Request, "request"),
    (Kind::Inspect, "inspect"),
    (Kind::Prepare, "prepare"),
    (Kind::Ready, "ready"),
    (Kind::Release, "release"),
    (Kind::Result, "result"),
    (Kind::Cancel, "cancel"),
];

impl Kind {
    pub fn name(self) -> &'static str {
        KINDS.iter().find(|(kind, _)| *kind == self).map(|(_, name)| *name).unwrap_or_default()
    }

    fn from_name(name: &str) -> Option<Self> {
        KINDS.iter().find(|(_, known)| *known == name).map(|(kind, _)| *kind)
    }

    fn handshake(self) -> bool {
        matches!(self, Self::Challenge | Self::Proof | Self::Attached)
    }

    /// Records held to the 4 KiB control bound.
    pub fn is_control(self) -> bool {
        self.handshake() || matches!(self, Self::Revoke | Self::Ack | Self::Cancel)
    }

    /// Whether `sender` may send this kind on `protocol`.
    pub fn allowed(self, protocol: Subprotocol, sender: Sender) -> bool {
        let bridge = sender == Sender::Bridge;
        if !bridge && sender != protocol.provider() {
            return false;
        }
        match (protocol, self) {
            (Subprotocol::Mount, Self::Challenge | Self::Attached) => bridge,
            (Subprotocol::Mount, Self::Proof) => !bridge,
            (Subprotocol::Mount, _) => false,
            (_, Self::Challenge | Self::Attached | Self::Cancel) => bridge,
            (_, Self::Proof | Self::Result) => !bridge,
            (Subprotocol::App, Self::Revoke | Self::Ack) => true,
            (Subprotocol::App, Self::Request) => bridge,
            (Subprotocol::Executor, Self::Inspect | Self::Prepare | Self::Release) => bridge,
            (Subprotocol::Executor, Self::Ready) => !bridge,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("message is {len} bytes, over the {limit}-byte limit")]
    TooLarge { len: usize, limit: usize },
    #[error("message is not UTF-8")]
    NotUtf8,
    #[error("message is not one strict JSON object: {0}")]
    Malformed(String),
    #[error("record has missing, unknown or misplaced fields")]
    Shape,
    #[error("{0} is not a record this side may receive here")]
    Kind(String),
    #[error("sequence {got} out of order; expected {expected}")]
    Sequence { got: u64, expected: u64 },
    #[error("{0} is not a canonical value")]
    Noncanonical(&'static str),
    #[error("record is not allowed before attachment completes")]
    Order,
    #[error("the sequence space for this connection is exhausted")]
    Exhausted,
    #[error("record signature is missing or does not verify")]
    Signature,
}

/// A record whose envelope passed every check. The body is still only the
/// sender's claim: its bindings are checked against independent values.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub kind: Kind,
    pub seq: u64,
    pub body: Map<String, Value>,
}

/// One direction-aware end of a provider channel, bound at handshake to one
/// subprotocol, role and connection epoch. Sequences are strictly
/// consecutive per direction from 1, and a consumed one is never reused.
#[derive(Debug, Clone)]
pub struct Channel {
    protocol: Subprotocol,
    local: Sender,
    peer: Sender,
    epoch: Option<u64>,
    attached: bool,
    sent: u64,
    received: u64,
    keys: Keys,
}

impl Channel {
    /// The bridge end. Its peer is the subprotocol's provider role.
    pub fn bridge(protocol: Subprotocol, keys: Keys) -> Self {
        Self::new(protocol, Sender::Bridge, protocol.provider(), keys)
    }

    /// The provider end for this subprotocol.
    pub fn provider(protocol: Subprotocol, keys: Keys) -> Self {
        Self::new(protocol, protocol.provider(), Sender::Bridge, keys)
    }

    fn new(protocol: Subprotocol, local: Sender, peer: Sender, keys: Keys) -> Self {
        Self { protocol, local, peer, epoch: None, attached: false, sent: 0, received: 0, keys }
    }

    pub fn protocol(&self) -> Subprotocol {
        self.protocol
    }

    pub fn epoch(&self) -> Option<u64> {
        self.epoch
    }

    /// The bridge's own epoch, chosen before it sends the challenge; the
    /// provider learns it from that challenge's `connection_epoch`.
    pub fn bind_epoch(&mut self, epoch: u64) -> Result<(), WireError> {
        match self.epoch {
            Some(bound) if bound != epoch => Err(WireError::Order),
            _ => {
                self.epoch = Some(epoch);
                Ok(())
            }
        }
    }

    /// Marks the channel attached once `attached` was sent or received.
    fn advance(&mut self, kind: Kind) -> Result<(), WireError> {
        let next = match (self.attached, self.sent + self.received) {
            (true, _) => return if kind.handshake() { Err(WireError::Order) } else { Ok(()) },
            (false, 0) => Kind::Challenge,
            (false, 1) => Kind::Proof,
            (false, 2) => Kind::Attached,
            _ => return Err(WireError::Order),
        };
        if kind != next {
            return Err(WireError::Order);
        }
        self.attached = kind == Kind::Attached;
        Ok(())
    }

    /// Check a frame length before reading its body.
    pub fn admit_length(&self, len: usize) -> Result<(), WireError> {
        let limit = self.protocol.message_limit();
        if len > limit {
            return Err(WireError::TooLarge { len, limit });
        }
        Ok(())
    }

    /// Validate one received message completely, then consume its sequence.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Record, WireError> {
        self.admit_length(bytes.len())?;
        let text = std::str::from_utf8(bytes).map_err(|_| WireError::NotUtf8)?;
        let mut envelope = match parse_strict(text)? {
            Value::Object(object) => object,
            _ => return Err(WireError::Shape),
        };
        if envelope.len() != 3 {
            return Err(WireError::Shape);
        }
        let (Some(Value::String(kind)), Some(Value::String(seq)), Some(Value::Object(mut body))) =
            (envelope.remove("kind"), envelope.remove("seq"), envelope.remove("body"))
        else {
            return Err(WireError::Shape);
        };
        let kind = Kind::from_name(&kind)
            .filter(|kind| kind.allowed(self.protocol, self.peer))
            .ok_or(WireError::Kind(kind))?;
        if kind.is_control() && bytes.len() > CONTROL_LIMIT {
            return Err(WireError::TooLarge { len: bytes.len(), limit: CONTROL_LIMIT });
        }
        let seq = parse_u64(&seq)?;
        let expected = self.received.checked_add(1).ok_or(WireError::Exhausted)?;
        if seq != expected {
            return Err(WireError::Sequence { got: seq, expected });
        }
        let mut probe = self.clone();
        probe.advance(kind)?;
        if kind == Kind::Challenge {
            let epoch = body
                .get("connection_epoch")
                .and_then(Value::as_str)
                .ok_or(WireError::Shape)?;
            probe.bind_epoch(parse_u64(epoch)?)?;
        }
        let signature: [u8; 64] = match body.remove("signature") {
            Some(Value::String(text)) => parse_bytes(&text)?.try_into().map_err(|_| WireError::Signature)?,
            _ => return Err(WireError::Signature),
        };
        let input = signing_input(self.protocol, self.peer, probe.epoch.ok_or(WireError::Order)?, kind, seq, &body)?;
        self.keys
            .peer
            .verify_strict(&signed_message(&input), &Signature::from_bytes(&signature))
            .map_err(|_| WireError::Signature)?;
        *self = probe;
        self.received = seq;
        Ok(Record { kind, seq, body })
    }

    /// Encode one outgoing record with the next sequence, or refuse it.
    pub fn send(&mut self, kind: Kind, mut body: Map<String, Value>) -> Result<Vec<u8>, WireError> {
        if !kind.allowed(self.protocol, self.local) {
            return Err(WireError::Kind(kind.name().into()));
        }
        // The signature is this end's own, never the caller's.
        if body.contains_key("signature") {
            return Err(WireError::Shape);
        }
        let seq = self.sent.checked_add(1).ok_or(WireError::Exhausted)?;
        let mut probe = self.clone();
        probe.advance(kind)?;
        if kind == Kind::Challenge {
            let epoch = body.get("connection_epoch").and_then(Value::as_str).ok_or(WireError::Shape)?;
            probe.bind_epoch(parse_u64(epoch)?)?;
        }
        let input = signing_input(self.protocol, self.local, probe.epoch.ok_or(WireError::Order)?, kind, seq, &body)?;
        let signature = (self.keys.signer.0)(&signed_message(&input)).ok_or(WireError::Signature)?;
        body.insert("signature".into(), Value::String(encode_bytes(&signature)));
        let mut envelope = Map::new();
        envelope.insert("body".into(), Value::Object(body));
        envelope.insert("kind".into(), Value::String(kind.name().into()));
        envelope.insert("seq".into(), Value::String(seq.to_string()));
        let bytes = canonical(&Value::Object(envelope))?;
        let limit = if kind.is_control() { CONTROL_LIMIT } else { self.protocol.message_limit() };
        if bytes.len() > limit {
            return Err(WireError::TooLarge { len: bytes.len(), limit });
        }
        // Re-read our own bytes with the receiver's rules before committing.
        let text = std::str::from_utf8(&bytes).map_err(|_| WireError::NotUtf8)?;
        parse_strict(text)?;
        *self = probe;
        self.sent = seq;
        Ok(bytes)
    }

    /// The sequence the next record sent on this channel carries.
    pub fn next_seq(&self) -> u64 {
        self.sent.saturating_add(1)
    }

}

/// RFC 8785 bytes of `[subprotocol, sender, connection_epoch, kind, seq,
/// body]`, removing only the outer `body.signature`. Nested signatures stay.
pub fn signing_input(
    protocol: Subprotocol,
    sender: Sender,
    epoch: u64,
    kind: Kind,
    seq: u64,
    body: &Map<String, Value>,
) -> Result<Vec<u8>, WireError> {
    let mut unsigned = body.clone();
    unsigned.remove("signature");
    canonical(&Value::Array(vec![
        Value::String(protocol.name().into()),
        Value::String(sender.name().into()),
        Value::String(epoch.to_string()),
        Value::String(kind.name().into()),
        Value::String(seq.to_string()),
        Value::Object(unsigned),
    ]))
}

/// A canonical decimal `u64`: no sign, fraction, exponent or leading zero.
pub fn parse_u64(text: &str) -> Result<u64, WireError> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if !canonical {
        return Err(WireError::Noncanonical("decimal integer"));
    }
    text.parse().map_err(|_| WireError::Noncanonical("decimal integer"))
}

/// Unpadded base64url whose re-encoding is the same text.
pub fn parse_bytes(text: &str) -> Result<Vec<u8>, WireError> {
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| WireError::Noncanonical("base64url"))?;
    if URL_SAFE_NO_PAD.encode(&bytes) != text {
        return Err(WireError::Noncanonical("base64url"));
    }
    Ok(bytes)
}

pub fn encode_bytes(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// RFC 8785 serialization of a value that holds no JSON numbers.
pub fn canonical(value: &Value) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut Vec<u8>) -> Result<(), WireError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(_) => return Err(WireError::Noncanonical("number")),
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(object) => {
            let mut keys: Vec<&String> = object.keys().collect();
            // RFC 8785 §3.2.3: order by UTF-16 code units.
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_string(key, out);
                out.push(b':');
                write_canonical(&object[key], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_string(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            control if (control as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", control as u32).as_bytes())
            }
            other => {
                let mut buffer = [0; 4];
                out.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Exactly one JSON object with no duplicate keys, no numbers and at most
/// [`MAX_DEPTH`] levels of nesting. Trailing or concatenated values fail.
fn parse_strict(text: &str) -> Result<Value, WireError> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = Strict { depth: 0 }
        .deserialize(&mut deserializer)
        .map_err(|error| WireError::Malformed(error.to_string()))?;
    deserializer.end().map_err(|error| WireError::Malformed(error.to_string()))?;
    Ok(value)
}

struct Strict {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl Strict {
    fn nested<E: serde::de::Error>(&self) -> Result<Strict, E> {
        let depth = self.depth + 1;
        if depth > MAX_DEPTH {
            return Err(E::custom(format!("nesting deeper than {MAX_DEPTH}")));
        }
        Ok(Strict { depth })
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value without numbers")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Value, E> {
        Err(E::custom("numbers are decimal strings on this wire"))
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Value, E> {
        Err(E::custom("numbers are decimal strings on this wire"))
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Value, E> {
        Err(E::custom("numbers are decimal strings on this wire"))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let inner = self.nested::<A::Error>()?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(Strict { depth: inner.depth })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let inner = self.nested::<A::Error>()?;
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(A::Error::custom(format!("duplicate field {key}")));
            }
            let value = map.next_value_seed(Strict { depth: inner.depth })?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn keys() -> (Keys, Keys) {
        let (bridge, provider) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        (
            Keys::new(Signer::from_key(bridge.clone()), provider.verifying_key()),
            Keys::new(Signer::from_key(provider), bridge.verifying_key()),
        )
    }

    fn attached_pair(protocol: Subprotocol) -> (Channel, Channel) {
        let (bridge_keys, provider_keys) = keys();
        let (mut bridge, mut provider) = (Channel::bridge(protocol, bridge_keys), Channel::provider(protocol, provider_keys));
        let challenge = bridge
            .send(Kind::Challenge, body(json!({"connection_epoch": "7", "challenge": encode_bytes(&[1; 32])})))
            .unwrap();
        provider.receive(&challenge).unwrap();
        let proof = provider.send(Kind::Proof, Map::new()).unwrap();
        bridge.receive(&proof).unwrap();
        provider.receive(&bridge.send(Kind::Attached, Map::new()).unwrap()).unwrap();
        (bridge, provider)
    }

    #[test]
    fn fixed_signing_vector_is_stable_across_binaries() {
        let body = body(json!({
            "signature": "AQID",
            "operation_id": "6f9619ff-8b86-4d01-b42d-00cf4fc964ff",
            "deadline_ms": "18446744073709551615",
            "nested": {"signature": "BAUG", "z": [true, null, "\u{1f}é"]},
        }));
        let bytes = signing_input(Subprotocol::Executor, Sender::Executor, 7, Kind::Result, 2, &body).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            r#"["3tched.executor.v1","executor","7","result","2",{"deadline_ms":"18446744073709551615","nested":{"signature":"BAUG","z":[true,null,"\u001fé"]},"operation_id":"6f9619ff-8b86-4d01-b42d-00cf4fc964ff"}]"#
        );
        // Key order and whitespace in the received text do not change it.
        let reordered = parse_strict(r#"{ "nested":{"z":[true,null,"\u001fé"],"signature":"BAUG"},"deadline_ms":"18446744073709551615","operation_id":"6f9619ff-8b86-4d01-b42d-00cf4fc964ff","signature":"AQID"}"#).unwrap();
        let again = signing_input(Subprotocol::Executor, Sender::Executor, 7, Kind::Result, 2, reordered.as_object().unwrap()).unwrap();
        assert_eq!(again, signing_input(Subprotocol::Executor, Sender::Executor, 7, Kind::Result, 2, &body).unwrap());
        // Role and epoch are part of the signed bytes.
        assert_ne!(again, signing_input(Subprotocol::Executor, Sender::Bridge, 7, Kind::Result, 2, &body).unwrap());
        assert_ne!(again, signing_input(Subprotocol::Executor, Sender::Executor, 8, Kind::Result, 2, &body).unwrap());
        assert_ne!(again, signing_input(Subprotocol::App, Sender::Executor, 7, Kind::Result, 2, &body).unwrap());
    }

    #[test]
    fn canonical_integers_and_bytes_only() {
        assert_eq!(parse_u64("18446744073709551615").unwrap(), u64::MAX);
        assert_eq!(parse_u64("0").unwrap(), 0);
        for bad in ["18446744073709551616", "01", "+1", "-0", "1.0", "1e3", "", " 1"] {
            assert!(parse_u64(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_bytes("AQID").unwrap(), [1, 2, 3]);
        for bad in ["AQID=", "AQI+", "AQI/", "AQJ"] {
            assert!(parse_bytes(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn strict_objects_only() {
        for bad in [
            r#"{"a":"1","a":"2"}"#,
            r#"{"a":1}"#,
            r#"{"a":1.5}"#,
            r#"{"a":"x"}{"b":"y"}"#,
            r#"{"a":"x"} trailing"#,
        ] {
            assert!(parse_strict(bad).is_err(), "{bad}");
        }
        let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        assert!(parse_strict(&nested(MAX_DEPTH)).is_ok());
        assert!(parse_strict(&nested(MAX_DEPTH + 1)).is_err());
    }

    #[test]
    fn handshake_order_roles_and_sequences_are_enforced() {
        let (mut bridge, mut provider) = attached_pair(Subprotocol::App);
        assert_eq!(bridge.epoch(), Some(7));
        assert_eq!(provider.epoch(), Some(7));
        let request = bridge.send(Kind::Request, body(json!({"operation_id": "x"}))).unwrap();
        // Replaying a consumed sequence fails, as does skipping one.
        assert_eq!(provider.receive(&request).unwrap().seq, 3);
        assert!(matches!(provider.receive(&request), Err(WireError::Sequence { .. })));
        // A provider cannot send bridge-only records, nor executor records.
        assert!(provider.send(Kind::Request, Map::new()).is_err());
        assert!(provider.send(Kind::Ready, Map::new()).is_err());
        // No second handshake on an attached channel.
        assert!(bridge.send(Kind::Challenge, body(json!({"connection_epoch": "7"}))).is_err());
        // A record from the wrong role is refused before its body is used.
        let mut other = Channel::bridge(Subprotocol::App, keys().0);
        let forged = br#"{"body":{},"kind":"request","seq":"1"}"#;
        assert!(matches!(other.receive(forged), Err(WireError::Kind(_))));
        // Before attachment only the handshake, in order.
        let mut fresh = Channel::provider(Subprotocol::Executor, keys().1);
        assert!(matches!(fresh.receive(br#"{"body":{},"kind":"inspect","seq":"1"}"#), Err(WireError::Order)));
    }

    #[test]
    fn limits_hold_at_the_exact_byte() {
        let (mut bridge, mut provider) = attached_pair(Subprotocol::Executor);
        let limit = Subprotocol::Executor.message_limit();
        let signed = json!({"body": {"p": "", "signature": encode_bytes(&[0; 64])}, "kind": "inspect", "seq": "3"});
        let envelope = canonical(&signed).unwrap().len();
        let fill = |extra: usize| body(json!({ "p": "a".repeat(limit - envelope + extra) }));
        let exact = bridge.clone().send(Kind::Inspect, fill(0)).unwrap();
        assert_eq!(exact.len(), limit);
        assert!(matches!(bridge.send(Kind::Inspect, fill(1)), Err(WireError::TooLarge { .. })));
        assert!(provider.clone().receive(&exact).is_ok());
        let mut over = exact.clone();
        over.insert(1, b' ');
        assert!(matches!(provider.receive(&over), Err(WireError::TooLarge { .. })));
        assert!(provider.admit_length(limit + 1).is_err());
        // Control records keep the smaller bound.
        let big_cancel = body(json!({"reason": "a".repeat(CONTROL_LIMIT)}));
        assert!(matches!(bridge.send(Kind::Cancel, big_cancel), Err(WireError::TooLarge { .. })));
        assert!(matches!(provider.receive(&[0xff, 0xfe]), Err(WireError::NotUtf8)));
        let bad_signature = br#"{"body":{"signature":"AQID="},"kind":"ready","seq":"3"}"#;
        assert!(Channel::bridge(Subprotocol::Executor, keys().0).receive(bad_signature).is_err());
    }

    #[test]
    fn every_record_is_signed_and_verified_under_the_peers_key() {
        let (mut bridge, mut provider) = attached_pair(Subprotocol::App);
        let request = bridge.send(Kind::Request, body(json!({"operation_id": "x"}))).unwrap();
        let tampered = String::from_utf8(request.clone()).unwrap().replace(r#""x""#, r#""y""#);
        assert!(matches!(provider.clone().receive(tampered.as_bytes()), Err(WireError::Signature)));
        let unsigned = br#"{"body":{"operation_id":"x"},"kind":"request","seq":"3"}"#;
        assert!(matches!(provider.clone().receive(unsigned), Err(WireError::Signature)));
        // Verified, the record is handed on without its signature.
        assert_eq!(provider.receive(&request).unwrap().body, body(json!({"operation_id": "x"})));
        // A caller cannot supply its own signature.
        assert!(matches!(bridge.send(Kind::Request, body(json!({"signature": "AQID"}))), Err(WireError::Shape)));
        // A provider holding another key is refused at its proof.
        let mut fresh = Channel::bridge(Subprotocol::App, keys().0);
        let other = Keys::new(Signer::from_key(SigningKey::from_bytes(&[9; 32])), SigningKey::from_bytes(&[1; 32]).verifying_key());
        let mut stranger = Channel::provider(Subprotocol::App, other);
        stranger.receive(&fresh.send(Kind::Challenge, body(json!({"connection_epoch": "7"}))).unwrap()).unwrap();
        assert!(matches!(fresh.receive(&stranger.send(Kind::Proof, Map::new()).unwrap()), Err(WireError::Signature)));
        assert!(signed_message(b"[]").starts_with(SIGNATURE_DOMAIN));
    }
}
