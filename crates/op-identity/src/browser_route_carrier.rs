//! Signed Decoy-to-host frames for browser route admission.
//!
//! The browser never emits this frame. The Decoy prepends exactly one signed
//! frame to a private carrier connection, waits for a one-byte host response,
//! and only then forwards the untouched browser TCP stream.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use uuid::Uuid;

const MAGIC: &[u8; 4] = b"BRC1";
const RESERVED_LEN: usize = 3;
const NONCE_LEN: usize = 16;
const KEY_ID_LEN: usize = 64;
const SIGNATURE_LEN: usize = 64;
const SIGNED_LEN: usize =
    MAGIC.len() + 1 + RESERVED_LEN + 16 + 16 + 8 + 8 + NONCE_LEN + 1 + KEY_ID_LEN;

pub const FRAME_LEN: usize = SIGNED_LEN + SIGNATURE_LEN;
pub const ACK: u8 = 0x06;
pub const NACK: u8 = 0x15;
pub const MAX_FRAME_LIFETIME_SECS: i64 = 900;
pub const MAX_CLOCK_SKEW_SECS: i64 = 30;

/// Signed-frame expiry for a route whose login lifetime is `route_expires_at`:
/// a rolling window of at most `MAX_FRAME_LIFETIME_SECS`, never past the route.
pub fn rolling_frame_expiry(route_expires_at: i64, now: i64) -> i64 {
    route_expires_at.min(now.saturating_add(MAX_FRAME_LIFETIME_SECS))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CarrierFrameKind {
    Bind = 1,
    Open = 2,
    Revoke = 3,
}

impl TryFrom<u8> for CarrierFrameKind {
    type Error = CarrierFrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Bind),
            2 => Ok(Self::Open),
            3 => Ok(Self::Revoke),
            _ => Err(CarrierFrameError::Malformed),
        }
    }
}

#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum CarrierFrameError {
    #[error("malformed BRC1 carrier frame")]
    Malformed,
    #[error("carrier key id must contain between 1 and 64 bytes")]
    InvalidKeyId,
    #[error("carrier frame UUIDs must be non-nil")]
    NilUuid,
    #[error("carrier frame has an invalid lifetime")]
    InvalidLifetime,
    #[error("carrier frame is expired")]
    Expired,
    #[error("carrier frame was issued too far in the future")]
    IssuedInFuture,
    #[error("carrier key id is not trusted")]
    UnknownKey,
    #[error("carrier signature does not verify")]
    BadSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCarrierFrame {
    pub kind: CarrierFrameKind,
    pub session_id: Uuid,
    pub generation: Uuid,
    pub issued_at: i64,
    pub expires_at: i64,
    pub nonce: [u8; NONCE_LEN],
    pub key_id: String,
    pub signature: [u8; SIGNATURE_LEN],
}

impl SignedCarrierFrame {
    /// Create a frame with a fresh replay nonce and sign its canonical bytes.
    pub fn sign(
        kind: CarrierFrameKind,
        session_id: Uuid,
        generation: Uuid,
        issued_at: i64,
        expires_at: i64,
        key_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<Self, CarrierFrameError> {
        let key_id = key_id.into();
        validate_key_id(&key_id)?;
        validate_ids(session_id, generation)?;
        validate_lifetime(issued_at, expires_at)?;

        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut frame = Self {
            kind,
            session_id,
            generation,
            issued_at,
            expires_at,
            nonce,
            key_id,
            signature: [0; SIGNATURE_LEN],
        };
        frame.signature = signing_key.sign(&frame.signing_bytes()).to_bytes();
        Ok(frame)
    }

    pub fn to_wire(&self) -> [u8; FRAME_LEN] {
        let signing = self.signing_bytes();
        let mut out = [0u8; FRAME_LEN];
        out[..SIGNED_LEN].copy_from_slice(&signing);
        out[SIGNED_LEN..].copy_from_slice(&self.signature);
        out
    }

    /// Decode framing only. Signature, time, and replay checks are separate.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, CarrierFrameError> {
        if bytes.len() != FRAME_LEN || &bytes[..MAGIC.len()] != MAGIC {
            return Err(CarrierFrameError::Malformed);
        }
        let mut offset = MAGIC.len();
        let kind = CarrierFrameKind::try_from(bytes[offset])?;
        offset += 1;
        if bytes[offset..offset + RESERVED_LEN] != [0; RESERVED_LEN] {
            return Err(CarrierFrameError::Malformed);
        }
        offset += RESERVED_LEN;
        let session_id = Uuid::from_bytes(read_array::<16>(bytes, &mut offset)?);
        let generation = Uuid::from_bytes(read_array::<16>(bytes, &mut offset)?);
        validate_ids(session_id, generation).map_err(|_| CarrierFrameError::Malformed)?;
        let issued_at = i64::from_le_bytes(read_array::<8>(bytes, &mut offset)?);
        let expires_at = i64::from_le_bytes(read_array::<8>(bytes, &mut offset)?);
        let nonce = read_array::<NONCE_LEN>(bytes, &mut offset)?;
        let key_id_len = bytes[offset] as usize;
        offset += 1;
        if key_id_len == 0 || key_id_len > KEY_ID_LEN {
            return Err(CarrierFrameError::Malformed);
        }
        let key_id_field = &bytes[offset..offset + KEY_ID_LEN];
        if key_id_field[key_id_len..].iter().any(|byte| *byte != 0) {
            return Err(CarrierFrameError::Malformed);
        }
        let key_id = std::str::from_utf8(&key_id_field[..key_id_len])
            .map_err(|_| CarrierFrameError::Malformed)?
            .to_owned();
        validate_key_id(&key_id).map_err(|_| CarrierFrameError::Malformed)?;
        offset += KEY_ID_LEN;
        debug_assert_eq!(offset, SIGNED_LEN);
        let signature = read_array::<SIGNATURE_LEN>(bytes, &mut offset)?;
        if offset != FRAME_LEN {
            return Err(CarrierFrameError::Malformed);
        }
        validate_lifetime(issued_at, expires_at)
            .map_err(|_| CarrierFrameError::Malformed)?;
        Ok(Self {
            kind,
            session_id,
            generation,
            issued_at,
            expires_at,
            nonce,
            key_id,
            signature,
        })
    }

    /// Decode, select the exact trusted key id, and strictly verify the frame.
    /// Replay rejection remains the host adapter's responsibility.
    pub fn decode_and_verify(
        bytes: &[u8; FRAME_LEN],
        trust: &HashMap<String, VerifyingKey>,
        now: i64,
    ) -> Result<Self, CarrierFrameError> {
        let frame = Self::from_wire(bytes)?;
        let verifying_key = trust
            .get(&frame.key_id)
            .ok_or(CarrierFrameError::UnknownKey)?;
        frame.verify_at(verifying_key, now)?;
        Ok(frame)
    }

    pub fn verify_at(
        &self,
        verifying_key: &VerifyingKey,
        now: i64,
    ) -> Result<(), CarrierFrameError> {
        validate_ids(self.session_id, self.generation)?;
        validate_lifetime(self.issued_at, self.expires_at)?;
        if now >= self.expires_at {
            return Err(CarrierFrameError::Expired);
        }
        if self.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(CarrierFrameError::IssuedInFuture);
        }
        let signature = Signature::from_bytes(&self.signature);
        verifying_key
            .verify_strict(&self.signing_bytes(), &signature)
            .map_err(|_| CarrierFrameError::BadSignature)
    }

    fn signing_bytes(&self) -> [u8; SIGNED_LEN] {
        let mut out = [0u8; SIGNED_LEN];
        let mut offset = 0;
        out[offset..offset + MAGIC.len()].copy_from_slice(MAGIC);
        offset += MAGIC.len();
        out[offset] = self.kind as u8;
        offset += 1 + RESERVED_LEN;
        out[offset..offset + 16].copy_from_slice(self.session_id.as_bytes());
        offset += 16;
        out[offset..offset + 16].copy_from_slice(self.generation.as_bytes());
        offset += 16;
        out[offset..offset + 8].copy_from_slice(&self.issued_at.to_le_bytes());
        offset += 8;
        out[offset..offset + 8].copy_from_slice(&self.expires_at.to_le_bytes());
        offset += 8;
        out[offset..offset + NONCE_LEN].copy_from_slice(&self.nonce);
        offset += NONCE_LEN;
        out[offset] = self.key_id.len() as u8;
        offset += 1;
        out[offset..offset + self.key_id.len()].copy_from_slice(self.key_id.as_bytes());
        out
    }
}

fn validate_key_id(key_id: &str) -> Result<(), CarrierFrameError> {
    if key_id.is_empty() || key_id.len() > KEY_ID_LEN || key_id.as_bytes().contains(&0) {
        return Err(CarrierFrameError::InvalidKeyId);
    }
    Ok(())
}

fn validate_ids(session_id: Uuid, generation: Uuid) -> Result<(), CarrierFrameError> {
    if session_id.is_nil() || generation.is_nil() {
        return Err(CarrierFrameError::NilUuid);
    }
    Ok(())
}

fn validate_lifetime(issued_at: i64, expires_at: i64) -> Result<(), CarrierFrameError> {
    let lifetime = expires_at
        .checked_sub(issued_at)
        .ok_or(CarrierFrameError::InvalidLifetime)?;
    if !(1..=MAX_FRAME_LIFETIME_SECS).contains(&lifetime) {
        return Err(CarrierFrameError::InvalidLifetime);
    }
    Ok(())
}

fn read_array<const N: usize>(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], CarrierFrameError> {
    let end = offset
        .checked_add(N)
        .ok_or(CarrierFrameError::Malformed)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(CarrierFrameError::Malformed)?
        .try_into()
        .map_err(|_| CarrierFrameError::Malformed)?;
    *offset = end;
    Ok(value)
}

/// Open one private carrier connection, send one signed frame, and require
/// the exact one-byte host acknowledgement within a single bounded deadline.
pub async fn connect_and_wait_ack(
    host: SocketAddr,
    frame: &SignedCarrierFrame,
    deadline: Duration,
) -> anyhow::Result<tokio::net::TcpStream> {
    anyhow::ensure!(!deadline.is_zero(), "carrier deadline must be positive");
    tokio::time::timeout(deadline, async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect(host).await?;
        stream.set_nodelay(true)?;
        stream.write_all(&frame.to_wire()).await?;
        stream.flush().await?;
        let mut response = [0u8; 1];
        stream.read_exact(&mut response).await?;
        anyhow::ensure!(response[0] == ACK, "host rejected browser carrier frame");
        Ok::<_, anyhow::Error>(stream)
    })
    .await
    .map_err(|_| anyhow::anyhow!("host browser carrier acknowledgement timed out"))?
}
