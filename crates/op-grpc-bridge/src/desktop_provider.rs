//! The bridge end of the Linux provider channels (design §3). The bridge
//! opens each channel with its own fresh challenge and epoch, and accepts a
//! proof only as an answer to that exact challenge, once. Verifying the
//! proof's key and bindings is the caller's, against values it derived
//! itself; nothing in a record is trusted for them.

use op_linux_desktop::wire::{self, Channel, Kind, Record, Subprotocol, WireError};
use serde_json::{Map, Value, json};

pub(crate) const CHALLENGE_BYTES: usize = 32;

pub(crate) struct ProviderHandshake {
    channel: Channel,
    challenge: [u8; CHALLENGE_BYTES],
}

impl ProviderHandshake {
    /// A channel with a fresh random challenge, and the first record to send.
    pub(crate) fn open(protocol: Subprotocol, epoch: u64) -> anyhow::Result<(Self, Vec<u8>)> {
        let mut challenge = [0u8; CHALLENGE_BYTES];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut challenge)
            .map_err(|_| anyhow::anyhow!("no secure randomness for a provider challenge"))?;
        Self::with_challenge(protocol, epoch, challenge)
    }

    fn with_challenge(
        protocol: Subprotocol,
        epoch: u64,
        challenge: [u8; CHALLENGE_BYTES],
    ) -> anyhow::Result<(Self, Vec<u8>)> {
        let mut channel = Channel::bridge(protocol);
        let body = object(json!({
            "challenge": wire::encode_bytes(&challenge),
            "connection_epoch": epoch.to_string(),
        }));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proof_answers_only_this_challenge_and_only_once() {
        let challenge = [9u8; CHALLENGE_BYTES];
        let (mut bridge, opening) =
            ProviderHandshake::with_challenge(Subprotocol::App, 11, challenge).unwrap();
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
        let (first, _) = ProviderHandshake::open(Subprotocol::Executor, 1).unwrap();
        let (second, _) = ProviderHandshake::open(Subprotocol::Executor, 1).unwrap();
        assert_ne!(first.challenge, second.challenge);
    }
}
