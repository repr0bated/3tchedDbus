//! Fresh-registration cryptography. The WG root is never serialized except
//! inside the authenticated encrypted record. SID1 and legacy perspective
//! formats are deliberately untouched. The issuer owns authorization,
//! durable revision floors and transport binding; this module is not a
//! substitute for those controls.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit as _, Payload},
};
use aes_kw::{KeyInit as _, KwAes256};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey as EdSigningKey;
use hkdf::Hkdf;
use ml_dsa::{MlDsa65, SigningKey as PqSigningKey};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"WGR1";
const KDF_DOMAIN: &[u8] = b"3tched/identity/kdf/v1\0";
const PLAIN_LEN: usize = 32 + 32 + 8 + 8 + 8;
const HEADER_LEN: usize = 4 + 32 + 8 + 12 + 40;
const WIRE_LEN: usize = HEADER_LEN + PLAIN_LEN + 16;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    Login = 1,
    Signing = 2,
}

/// Public-only value obtained from a trusted current authority, never inferred
/// from the encrypted record being restored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRevision {
    pub revision: u64,
    pub login_generation: u64,
    pub signing_generation: u64,
}

impl KeyRevision {
    pub const INITIAL: Self = Self {
        revision: 1,
        login_generation: 0,
        signing_generation: 0,
    };
}

/// Hybrid public binding; the issuer must authenticate this record and commit
/// it before releasing the credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicBinding {
    pub wireguard_public: [u8; 32],
    pub purpose: PurposeCode,
    pub generation: u64,
    pub ed25519_public: [u8; 32],
    pub ml_dsa_65_public: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurposeCode {
    Login,
    Signing,
}

impl From<Purpose> for PurposeCode {
    fn from(value: Purpose) -> Self {
        match value {
            Purpose::Login => Self::Login,
            Purpose::Signing => Self::Signing,
        }
    }
}

pub struct PrivateRegistration {
    wg: Zeroizing<[u8; 32]>,
    entropy: Zeroizing<[u8; 32]>,
    revision: KeyRevision,
}

fn random_secret() -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    OsRng.try_fill_bytes(&mut *out).map_err(|_| anyhow!("OS RNG unavailable"))?;
    Ok(out)
}

fn get_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| anyhow!("invalid private registration record"))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(get_array(&bytes[offset..offset + 8])?))
}

impl PrivateRegistration {
    /// Generate the fresh root and independent entropy. No personal fields.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            wg: random_secret()?,
            entropy: random_secret()?,
            revision: KeyRevision::INITIAL,
        })
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        *PublicKey::from(&StaticSecret::from(*self.wg)).as_bytes()
    }

    pub fn public_key(&self) -> String {
        STANDARD.encode(self.public_key_bytes())
    }

    pub fn revision(&self) -> KeyRevision {
        self.revision
    }

    fn generation(&self, purpose: Purpose) -> u64 {
        match purpose {
            Purpose::Login => self.revision.login_generation,
            Purpose::Signing => self.revision.signing_generation,
        }
    }

    fn seed(&self, purpose: Purpose, component: u8) -> Result<Zeroizing<[u8; 32]>> {
        let hk = Hkdf::<Sha256>::new(Some(&self.entropy[..]), &self.wg[..]);
        let mut info = KDF_DOMAIN.to_vec();
        info.extend([purpose as u8, component]);
        info.extend(self.generation(purpose).to_be_bytes());
        info.extend(self.public_key_bytes());
        let mut seed = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *seed).map_err(|_| anyhow!("credential derivation failed"))?;
        Ok(seed)
    }

    fn keys(&self, purpose: Purpose) -> Result<(EdSigningKey, PqSigningKey<MlDsa65>)> {
        let ed_seed = self.seed(purpose, 1)?;
        let pq_seed = self.seed(purpose, 2)?;
        let mut encoded_seed = ml_dsa::Seed::default();
        encoded_seed.copy_from_slice(&pq_seed[..]);
        let pq = PqSigningKey::<MlDsa65>::from_seed(&encoded_seed);
        use zeroize::Zeroize;
        encoded_seed.zeroize();
        Ok((EdSigningKey::from_bytes(&ed_seed), pq))
    }

    pub fn signing_binding(&self) -> Result<PublicBinding> {
        let purpose = Purpose::Signing;
        let (ed, pq) = self.keys(purpose)?;
        let pq_key = ml_dsa::Keypair::verifying_key(&pq);
        Ok(PublicBinding {
            wireguard_public: self.public_key_bytes(),
            purpose: purpose.into(),
            generation: self.generation(purpose),
            ed25519_public: ed.verifying_key().to_bytes(),
            ml_dsa_65_public: pq_key.encode().to_vec(),
        })
    }

    /// Caller must obtain and atomically commit the next revision through the
    /// existing issuer's authoritative state. No counter wrap or sibling change.
    pub fn rotate(&mut self, expected: KeyRevision, purpose: Purpose) -> Result<KeyRevision> {
        ensure!(self.revision == expected, "stale credential revision");
        let revision = expected.revision.checked_add(1).ok_or_else(|| anyhow!("credential revision exhausted"))?;
        let next = self.generation(purpose).checked_add(1).ok_or_else(|| anyhow!("credential generation exhausted"))?;
        match purpose {
            Purpose::Login => self.revision.login_generation = next,
            Purpose::Signing => self.revision.signing_generation = next,
        }
        self.revision.revision = revision;
        Ok(self.revision)
    }

    /// AES-256-KW (RFC 3394) wraps a new random DEK each time; AES-256-GCM
    /// authenticates the complete identity header. The KEK itself is never
    /// stored here. AES-KW avoids a persistent wrapping nonce.
    pub fn seal(&self, kek: &[u8; 32]) -> Result<Vec<u8>> {
        let dek = random_secret()?;
        let mut nonce = [0u8; 12];
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| anyhow!("OS RNG unavailable"))?;
        let kw = KwAes256::new(&(*kek).into());
        let mut wrapped = [0u8; 40];
        kw.wrap_key(&dek[..], &mut wrapped).map_err(|_| anyhow!("DEK wrapping failed"))?;
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.extend(self.public_key_bytes());
        header.extend(self.revision.revision.to_be_bytes());
        header.extend(nonce);
        header.extend(wrapped);
        let mut plain = Zeroizing::new(Vec::with_capacity(PLAIN_LEN));
        plain.extend_from_slice(&self.wg[..]);
        plain.extend_from_slice(&self.entropy[..]);
        plain.extend(self.revision.revision.to_be_bytes());
        plain.extend(self.revision.login_generation.to_be_bytes());
        plain.extend(self.revision.signing_generation.to_be_bytes());
        let cipher = Aes256Gcm::new_from_slice(&dek[..]).map_err(|_| anyhow!("invalid DEK"))?;
        let encrypted = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &header })
            .map_err(|_| anyhow!("private registration encryption failed"))?;
        header.extend(encrypted);
        Ok(header)
    }

    /// An authenticated envelope alone is not rollback protection: require the
    /// exact revision and public key from a trusted, independently current record.
    pub fn open(wire: &[u8], kek: &[u8; 32], expected_public: &[u8; 32], expected: KeyRevision) -> Result<Self> {
        ensure!(wire.len() == WIRE_LEN && &wire[..4] == MAGIC, "invalid private registration envelope");
        ensure!(&wire[4..36] == expected_public && u64_at(wire, 36)? == expected.revision, "identity or revision mismatch");
        let kw = KwAes256::new(&(*kek).into());
        let mut dek = Zeroizing::new([0u8; 32]);
        kw.unwrap_key(&wire[56..96], &mut dek[..]).map_err(|_| anyhow!("private registration authentication failed"))?;
        let cipher = Aes256Gcm::new_from_slice(&dek[..]).map_err(|_| anyhow!("invalid DEK"))?;
        let plain = Zeroizing::new(cipher.decrypt(Nonce::from_slice(&wire[44..56]), Payload { msg: &wire[HEADER_LEN..], aad: &wire[..HEADER_LEN] })
            .map_err(|_| anyhow!("private registration authentication failed"))?);
        ensure!(plain.len() == PLAIN_LEN, "invalid encrypted identity length");
        let revision = KeyRevision {
            revision: u64_at(&plain, 64)?,
            login_generation: u64_at(&plain, 72)?,
            signing_generation: u64_at(&plain, 80)?,
        };
        ensure!(revision == expected, "stale encrypted credential generations");
        let mut wg = Zeroizing::new([0u8; 32]);
        wg.copy_from_slice(&plain[..32]);
        let mut entropy = Zeroizing::new([0u8; 32]);
        entropy.copy_from_slice(&plain[32..64]);
        let record = Self { wg, entropy, revision };
        ensure!(&record.public_key_bytes() == expected_public, "private/public root mismatch");
        Ok(record)
    }

    /// Both secrets are part of the one logical login generation. Ordinary
    /// WireGuard clients use the derived X25519 secret and PSK, never the root.
    pub fn login_credentials(&self) -> Result<WireGuardLogin> {
        let private = self.seed(Purpose::Login, 3)?;
        let psk = self.seed(Purpose::Login, 4)?;
        let public = *PublicKey::from(&StaticSecret::from(*private)).as_bytes();
        Ok(WireGuardLogin { private, psk, public, generation: self.revision.login_generation })
    }

    /// The caller is the already-authorized existing perspective issuer. The
    /// Ed25519 key retains the existing PKB1/PKS1 contract; private components
    /// are not returned through registration or published schema state.
    pub fn issue_perspective(
        &self,
        issuer: &EdSigningKey,
        issuer_key_id: &str,
        now: i64,
    ) -> Result<crate::perspective::Perspective> {
        let (ed, _) = self.keys(Purpose::Signing)?;
        let binding = crate::perspective::PerspectiveBinding::issue(
            issuer, issuer_key_id, &self.public_key(), ed.verifying_key(), now,
        )?;
        crate::perspective::Perspective::new(ed, binding)
    }
}

/// Secret transport material; deliberately no Debug, Clone or Serialize.
/// The server installs the PSK for the public peer and supplies the same
/// derived client key/PSK only in a protected, one-time config delivery.
pub struct WireGuardLogin {
    private: Zeroizing<[u8; 32]>,
    psk: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    generation: u64,
}

impl WireGuardLogin {
    pub fn public_key(&self) -> String { STANDARD.encode(self.public) }
    pub fn generation(&self) -> u64 { self.generation }

    /// Only for the trusted Decoy kernel configuration path. Do not include
    /// the returned key in a public schema field, receipt, or log.
    pub fn peer_preshared_key(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(self.psk.as_slice()))
    }

    /// Render the normal wg-quick config in a zeroizing buffer. This is
    /// intentionally a secret response, not a durable JSON/data-store field.
    /// Caller must deliver over the authenticated single-use download.
    pub fn client_config(
        &self,
        address: &str,
        endpoint: &str,
        decoy_public: &[u8; 32],
        allowed_ips: &str,
    ) -> Result<Zeroizing<String>> {
        use std::fmt::Write as _;
        fn valid_cidr(value: &str) -> bool {
            let Some((ip, prefix)) = value.trim().split_once('/') else { return false; };
            let Ok(ip) = ip.parse::<std::net::IpAddr>() else { return false; };
            let Ok(prefix) = prefix.parse::<u8>() else { return false; };
            prefix <= if ip.is_ipv4() { 32 } else { 128 }
        }
        ensure!(!address.chars().any(char::is_control) && valid_cidr(address), "invalid client WireGuard address");
        ensure!(!allowed_ips.chars().any(char::is_control) && allowed_ips.split(',').all(valid_cidr) && !allowed_ips.trim().is_empty(),
            "invalid WireGuard allowed IPs");
        ensure!(!endpoint.is_empty() && endpoint.len() <= 320 && !endpoint.chars().any(|c| c.is_control() || c.is_whitespace()),
            "invalid WireGuard endpoint");
        // Validate hostname:port or bracketed IPv6:port without network I/O.
        let (host, port) = endpoint.rsplit_once(':').ok_or_else(|| anyhow!("WireGuard endpoint requires a port"))?;
        ensure!(!host.is_empty() && port.parse::<u16>().is_ok_and(|n| n != 0)
            && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)),
            "invalid WireGuard endpoint");
        let private = Zeroizing::new(STANDARD.encode(self.private.as_slice()));
        let psk = self.peer_preshared_key();
        let mut out = Zeroizing::new(String::new());
        writeln!(&mut *out, "[Interface]\nPrivateKey = {}\nAddress = {}\n\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = {}\nAllowedIPs = {}",
            private.as_str(), address.trim(), STANDARD.encode(decoy_public), psk.as_str(), endpoint, allowed_ips.trim())?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn independent_rotation_and_envelope_revision() {
        let kek = [0x42; 32];
        let mut identity = PrivateRegistration::generate().unwrap();
        let p = identity.public_key_bytes();
        let start = identity.revision();
        let old_login = identity.login_credentials().unwrap().public_key();
        let old_sign = identity.signing_binding().unwrap();
        let old_wire = identity.seal(&kek).unwrap();
        identity.rotate(start, Purpose::Login).unwrap();
        let current = identity.revision();
        assert_eq!(p, identity.public_key_bytes());
        assert_eq!(old_sign, identity.signing_binding().unwrap());
        assert_ne!(old_login, identity.login_credentials().unwrap().public_key());
        assert!(PrivateRegistration::open(&old_wire, &kek, &p, current).is_err());
        let wire = identity.seal(&kek).unwrap();
        let loaded = PrivateRegistration::open(&wire, &kek, &p, current).unwrap();
        assert_eq!(loaded.login_credentials().unwrap().public_key(), identity.login_credentials().unwrap().public_key());
        assert!(PrivateRegistration::open(&wire, &[0x23; 32], &p, current).is_err());
        let mut corrupt = wire;
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(PrivateRegistration::open(&corrupt, &kek, &p, current).is_err());
    }

    #[test]
    fn ordinary_wireguard_config_never_uses_root() {
        let identity = PrivateRegistration::generate().unwrap();
        let login = identity.login_credentials().unwrap();
        assert_ne!(login.public_key(), identity.public_key());
        let cfg = login.client_config("10.0.0.8/32", "vpn.example.test:51820", &[3; 32], "10.0.0.0/24").unwrap();
        assert!(cfg.contains("[Interface]\nPrivateKey = "));
        assert!(cfg.contains("[Peer]\nPublicKey = "));
        assert!(cfg.contains("PresharedKey = "));
        assert!(!cfg.contains(&STANDARD.encode(identity.wg.as_slice())));
        assert!(login.client_config("10.0.0.8/32\nPostUp = command", "vpn.example.test:51820", &[3; 32], "10.0.0.0/24").is_err());
    }
}
