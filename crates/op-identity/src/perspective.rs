//! Perspective key: the container's signing key (owner, 2026-12-18).
//!
//! A WireGuard key is X25519, made for key exchange, so it does not sign. The
//! perspective key is an Ed25519 key derived once from the same secret as the
//! container's WireGuard key, with its own KDF context. The derivation is
//! one-way: the perspective key never reveals the WireGuard private key.
//!
//! The holder of the WireGuard secret derives it once (the Decoy for its own
//! server key, which is the control-plane chatbot's identity; a user's device
//! from its seed for a user identity) and hands it to the container with a
//! Decoy-signed binding (PKB1) that names the WireGuard key and the perspective
//! public key. From then on the container signs on its own; the Decoy is not
//! in the runtime path.
//!
//! ```text
//! binding wire    = b"PKB1" || body || signature[64]   (signed by the Decoy key)
//! body            = u32le(32) || wireguard_pubkey || u32le(32) || perspective_pubkey
//!                   || i64le(issued_at) || u32le(len) || decoy_key_id
//! seal signature  = Ed25519(perspective, b"PKS1" || u32le(32) || wireguard_pubkey
//!                   || u32le(len) || operation_id || u32le(len) || payload)
//! ```
//!
//! OSCAL subid: `mut.service.identity.perspective-bind@v1`
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// KDF context for the perspective key. Changing it changes every key.
pub const KDF_CONTEXT: &str = "op-identity perspective-key v1";
/// File names in the identity volume (`/agent/user` inside the container).
pub const KEY_FILE: &str = "perspective.key";
pub const BINDING_FILE: &str = "perspective.binding";

const BINDING_MAGIC: &[u8; 4] = b"PKB1";
const SEAL_MAGIC: &[u8; 4] = b"PKS1";
/// Prefix of a Linux desktop provider-channel record signature, so a record
/// signature can never be read as a seal or a binding.
pub const PROVIDER_MAGIC: &[u8; 4] = b"PKP1";
const SIGNATURE_LEN: usize = 64;
const MAX_BINDING_LEN: usize = 1024;
const MAX_KEY_ID_LEN: usize = 256;

/// Derive the perspective key from a WireGuard private key.
pub fn derive(wireguard_private: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&blake3::derive_key(KDF_CONTEXT, wireguard_private))
}

/// The canonical-base64 X25519 public key for a WireGuard private key.
pub fn wireguard_public(wireguard_private: &[u8; 32]) -> String {
    let secret = x25519_dalek::StaticSecret::from(*wireguard_private);
    base64::engine::general_purpose::STANDARD
        .encode(x25519_dalek::PublicKey::from(&secret).as_bytes())
}

fn decode32(value: &str, what: &str) -> Result<[u8; 32]> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .with_context(|| format!("{what} is not standard base64"))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow!("{what} is not 32 bytes"))?;
    ensure!(
        base64::engine::general_purpose::STANDARD.encode(bytes) == value.trim(),
        "{what} is not canonical base64"
    );
    Ok(bytes)
}

fn push(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("PKB1 field fits in u32");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

fn take<'a>(wire: &mut &'a [u8]) -> Result<&'a [u8]> {
    ensure!(wire.len() >= 4, "malformed perspective binding");
    let len = u32::from_le_bytes(wire[..4].try_into().expect("4 bytes")) as usize;
    ensure!(wire.len() >= 4 + len, "malformed perspective binding");
    let field = &wire[4..4 + len];
    *wire = &wire[4 + len..];
    Ok(field)
}

/// The Decoy's statement that a perspective key belongs to a WireGuard key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerspectiveBinding {
    pub wireguard_pubkey: String,
    pub perspective_pubkey: VerifyingKey,
    pub issued_at: i64,
    pub decoy_key_id: String,
    pub signature: [u8; SIGNATURE_LEN],
}

impl PerspectiveBinding {
    fn signing_bytes(
        wireguard: &[u8; 32],
        perspective: &VerifyingKey,
        issued_at: i64,
        key_id: &str,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 4 + 32 + 4 + 32 + 8 + 4 + key_id.len());
        out.extend_from_slice(BINDING_MAGIC);
        push(&mut out, wireguard);
        push(&mut out, perspective.as_bytes());
        out.extend_from_slice(&issued_at.to_le_bytes());
        push(&mut out, key_id.as_bytes());
        out
    }

    /// Sign a binding with the Decoy key.
    pub fn issue(
        decoy: &SigningKey,
        decoy_key_id: &str,
        wireguard_pubkey: &str,
        perspective_pubkey: VerifyingKey,
        issued_at: i64,
    ) -> Result<Self> {
        ensure!(
            !decoy_key_id.is_empty() && decoy_key_id.len() <= MAX_KEY_ID_LEN,
            "decoy key id must be 1..={MAX_KEY_ID_LEN} bytes"
        );
        let wireguard = decode32(wireguard_pubkey, "WireGuard public key")?;
        let signature = decoy
            .sign(&Self::signing_bytes(
                &wireguard,
                &perspective_pubkey,
                issued_at,
                decoy_key_id,
            ))
            .to_bytes();
        Ok(Self {
            wireguard_pubkey: wireguard_pubkey.trim().to_string(),
            perspective_pubkey,
            issued_at,
            decoy_key_id: decoy_key_id.to_string(),
            signature,
        })
    }

    pub fn to_wire(&self) -> Result<Vec<u8>> {
        let wireguard = decode32(&self.wireguard_pubkey, "WireGuard public key")?;
        let mut out = Self::signing_bytes(
            &wireguard,
            &self.perspective_pubkey,
            self.issued_at,
            &self.decoy_key_id,
        );
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Standard base64 of the wire form, as stored in [`BINDING_FILE`].
    pub fn to_base64(&self) -> Result<String> {
        Ok(base64::engine::general_purpose::STANDARD.encode(self.to_wire()?))
    }

    /// Decode, verify the Decoy signature against `trusted` and require the
    /// binding to name `expected_wireguard_pubkey`.
    pub fn verify(
        wire: &[u8],
        trusted: &HashMap<String, VerifyingKey>,
        expected_wireguard_pubkey: &str,
    ) -> Result<Self> {
        let binding = Self::verify_signed(wire, trusted)?;
        ensure!(
            binding.wireguard_pubkey == expected_wireguard_pubkey.trim(),
            "perspective binding is for a different WireGuard key"
        );
        Ok(binding)
    }

    /// Decode and verify the Decoy signature against `trusted`, for whichever
    /// WireGuard key the binding names. The caller checks that key's identity.
    pub fn verify_signed(wire: &[u8], trusted: &HashMap<String, VerifyingKey>) -> Result<Self> {
        ensure!(wire.len() <= MAX_BINDING_LEN, "perspective binding too large");
        ensure!(
            wire.len() > BINDING_MAGIC.len() + SIGNATURE_LEN && wire.starts_with(BINDING_MAGIC),
            "malformed perspective binding"
        );
        let (signed, signature) = wire.split_at(wire.len() - SIGNATURE_LEN);
        let mut rest = &signed[BINDING_MAGIC.len()..];
        let wireguard: [u8; 32] = take(&mut rest)?
            .try_into()
            .map_err(|_| anyhow!("malformed perspective binding"))?;
        let perspective: [u8; 32] = take(&mut rest)?
            .try_into()
            .map_err(|_| anyhow!("malformed perspective binding"))?;
        ensure!(rest.len() >= 8, "malformed perspective binding");
        let issued_at = i64::from_le_bytes(rest[..8].try_into().expect("8 bytes"));
        rest = &rest[8..];
        let key_id = std::str::from_utf8(take(&mut rest)?)
            .context("perspective binding key id is not UTF-8")?
            .to_string();
        ensure!(rest.is_empty(), "malformed perspective binding");
        let decoy = trusted
            .get(&key_id)
            .context("perspective binding decoy key is not trusted")?;
        let signature: [u8; SIGNATURE_LEN] = signature.try_into().expect("64 bytes");
        decoy
            .verify_strict(signed, &Signature::from_bytes(&signature))
            .map_err(|_| anyhow!("perspective binding signature does not verify"))?;
        Ok(Self {
            wireguard_pubkey: base64::engine::general_purpose::STANDARD.encode(wireguard),
            perspective_pubkey: VerifyingKey::from_bytes(&perspective)
                .context("perspective public key is not a valid Ed25519 key")?,
            issued_at,
            decoy_key_id: key_id,
            signature,
        })
    }

    /// [`Self::verify`] for the standard-base64 text of [`BINDING_FILE`].
    pub fn verify_base64(
        text: &str,
        trusted: &HashMap<String, VerifyingKey>,
        expected_wireguard_pubkey: &str,
    ) -> Result<Self> {
        Self::verify(&decode_text(text)?, trusted, expected_wireguard_pubkey)
    }

    /// [`Self::verify_signed`] for standard-base64 text.
    pub fn verify_signed_base64(text: &str, trusted: &HashMap<String, VerifyingKey>) -> Result<Self> {
        Self::verify_signed(&decode_text(text)?, trusted)
    }

    /// The perspective public key as standard base64.
    pub fn perspective_pubkey_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.perspective_pubkey.as_bytes())
    }
}

fn decode_text(text: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .context("perspective binding is not standard base64")
}

fn seal_bytes(wireguard: &[u8; 32], operation_id: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 32 + operation_id.len() + payload.len());
    out.extend_from_slice(SEAL_MAGIC);
    push(&mut out, wireguard);
    push(&mut out, operation_id.as_bytes());
    push(&mut out, payload);
    out
}

/// A container's perspective key with the binding that proves whose it is.
pub struct Perspective {
    key: SigningKey,
    pub binding: PerspectiveBinding,
}

impl Perspective {
    /// Pair a key with its binding; the binding must name this key.
    pub fn new(key: SigningKey, binding: PerspectiveBinding) -> Result<Self> {
        ensure!(
            key.verifying_key() == binding.perspective_pubkey,
            "perspective key does not match its binding"
        );
        Ok(Self { key, binding })
    }

    /// Sign `payload` for the ledger operation `operation_id`.
    pub fn sign(&self, operation_id: &str, payload: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        let wireguard = decode32(&self.binding.wireguard_pubkey, "WireGuard public key")?;
        Ok(self
            .key
            .sign(&seal_bytes(&wireguard, operation_id, payload))
            .to_bytes())
    }

    /// Sign one provider-channel record. `message` is the wire's
    /// `PKP1 || u32le(len) || signing_input`; anything else is refused.
    pub fn sign_provider_record(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        ensure!(provider_framed(message), "not a provider record message");
        Ok(self.key.sign(message).to_bytes())
    }
}

fn provider_framed(message: &[u8]) -> bool {
    message.len() >= 8
        && message.starts_with(PROVIDER_MAGIC)
        && u32::from_le_bytes(message[4..8].try_into().expect("4 bytes")) as usize == message.len() - 8
}

/// Verify a seal signature made by [`Perspective::sign`] under `binding`.
pub fn verify_seal(
    binding: &PerspectiveBinding,
    operation_id: &str,
    payload: &[u8],
    signature: &[u8],
) -> Result<()> {
    let wireguard = decode32(&binding.wireguard_pubkey, "WireGuard public key")?;
    let signature: [u8; SIGNATURE_LEN] = signature
        .try_into()
        .map_err(|_| anyhow!("seal signature is not 64 bytes"))?;
    binding
        .perspective_pubkey
        .verify(
            &seal_bytes(&wireguard, operation_id, payload),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("seal signature does not verify"))
}

/// Read a root-owned, 0600, single-link file holding standard base64.
fn read_private(path: &Path) -> Result<String> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {}", path.display()))?;
    ensure!(metadata.is_file(), "{} is not a regular file", path.display());
    ensure!(metadata.uid() == 0, "{} is not root-owned", path.display());
    ensure!(
        metadata.mode() & 0o7777 == 0o600,
        "{} mode must be 0600",
        path.display()
    );
    ensure!(metadata.nlink() == 1, "{} has multiple links", path.display());
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// Load the perspective key and binding from an identity volume directory.
/// Returns `None` when the volume has neither file (not handed over yet).
pub fn load(
    dir: &Path,
    trusted: &HashMap<String, VerifyingKey>,
    wireguard_pubkey: &str,
) -> Result<Option<Perspective>> {
    let key_path = dir.join(KEY_FILE);
    let binding_path = dir.join(BINDING_FILE);
    match (key_path.try_exists()?, binding_path.try_exists()?) {
        (false, false) => return Ok(None),
        (true, true) => {}
        _ => anyhow::bail!("identity volume holds only one of {KEY_FILE} and {BINDING_FILE}"),
    }
    let key = SigningKey::from_bytes(&decode32(&read_private(&key_path)?, "perspective key")?);
    let binding =
        PerspectiveBinding::verify_base64(&read_private(&binding_path)?, trusted, wireguard_pubkey)?;
    Perspective::new(key, binding).map(Some)
}

/// The identity volume's Decoy-signed binding alone, for checking what the
/// identity signed. `None` when it has not been handed over.
pub fn load_binding(
    dir: &Path,
    trusted: &HashMap<String, VerifyingKey>,
    wireguard_pubkey: &str,
) -> Result<Option<PerspectiveBinding>> {
    let path = dir.join(BINDING_FILE);
    if !path.try_exists()? {
        return Ok(None);
    }
    PerspectiveBinding::verify_base64(&read_private(&path)?, trusted, wireguard_pubkey).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoy() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    fn trust() -> HashMap<String, VerifyingKey> {
        HashMap::from([("decoy-1".to_string(), decoy().verifying_key())])
    }

    #[test]
    fn derivation_is_stable_and_differs_per_secret() {
        assert_eq!(derive(&[1u8; 32]).to_bytes(), derive(&[1u8; 32]).to_bytes());
        assert_ne!(derive(&[1u8; 32]).to_bytes(), derive(&[2u8; 32]).to_bytes());
        // Never the WireGuard secret itself.
        assert_ne!(derive(&[1u8; 32]).to_bytes(), [1u8; 32]);
    }

    #[test]
    fn binding_round_trips_and_signs_seals() {
        let secret = [3u8; 32];
        let wg = wireguard_public(&secret);
        let key = derive(&secret);
        let binding =
            PerspectiveBinding::issue(&decoy(), "decoy-1", &wg, key.verifying_key(), 7).unwrap();
        let text = binding.to_base64().unwrap();
        let verified = PerspectiveBinding::verify_base64(&text, &trust(), &wg).unwrap();
        assert_eq!(verified, binding);
        let perspective = Perspective::new(key, verified).unwrap();
        let signature = perspective.sign("op-1", b"payload").unwrap();
        verify_seal(&perspective.binding, "op-1", b"payload", &signature).unwrap();
        assert!(verify_seal(&perspective.binding, "op-2", b"payload", &signature).is_err());
        assert!(verify_seal(&perspective.binding, "op-1", b"other", &signature).is_err());
    }

    #[test]
    fn binding_refuses_other_keys_and_untrusted_decoys() {
        let wg = wireguard_public(&[3u8; 32]);
        let other = wireguard_public(&[4u8; 32]);
        let key = derive(&[3u8; 32]);
        let text = PerspectiveBinding::issue(&decoy(), "decoy-1", &wg, key.verifying_key(), 7)
            .unwrap()
            .to_base64()
            .unwrap();
        assert!(PerspectiveBinding::verify_base64(&text, &trust(), &other).is_err());
        let stranger = HashMap::from([(
            "decoy-1".to_string(),
            SigningKey::from_bytes(&[8u8; 32]).verifying_key(),
        )]);
        assert!(PerspectiveBinding::verify_base64(&text, &stranger, &wg).is_err());
        let wrong = derive(&[5u8; 32]);
        let binding = PerspectiveBinding::verify_base64(&text, &trust(), &wg).unwrap();
        assert!(Perspective::new(wrong, binding).is_err());
    }

    #[test]
    fn provider_records_are_signed_only_in_their_own_frame() {
        let secret = [3u8; 32];
        let wg = wireguard_public(&secret);
        let key = derive(&secret);
        let binding =
            PerspectiveBinding::issue(&decoy(), "decoy-1", &wg, key.verifying_key(), 7).unwrap();
        let perspective = Perspective::new(key, binding).unwrap();
        let input = b"[\"3tched.app.v1\"]";
        let mut message = PROVIDER_MAGIC.to_vec();
        message.extend_from_slice(&(input.len() as u32).to_le_bytes());
        message.extend_from_slice(input);
        let signature = perspective.sign_provider_record(&message).unwrap();
        perspective
            .binding
            .perspective_pubkey
            .verify(&message, &Signature::from_bytes(&signature))
            .unwrap();
        // A seal's bytes, a bare input or a wrong length are never signed here.
        assert!(perspective.sign_provider_record(input).is_err());
        assert!(perspective.sign_provider_record(&seal_bytes(&[0; 32], "op", b"x")).is_err());
        message.push(0);
        assert!(perspective.sign_provider_record(&message).is_err());
    }
}
