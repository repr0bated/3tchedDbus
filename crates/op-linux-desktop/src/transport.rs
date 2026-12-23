//! The provider's outbound connection to the identity door (design §3).
//! Only WebPKI validation against the root-owned distribution CA bundle and
//! the exact door name are trusted; every record is checked against the
//! peer's perspective key by the wire channel and every binding above it. One negotiated
//! subprotocol, binary messages only, no extensions, bounded frames.

use crate::wire::{Channel, Keys, Kind, Record, Subprotocol};
use anyhow::{Context, Result, bail, ensure};
use futures::{SinkExt, StreamExt};
use serde_json::{Map, Value};
use std::{net::SocketAddr, os::unix::fs::MetadataExt, path::Path, sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig},
};

/// The only name the door is accepted under, checked against its SAN.
pub const DOOR_NAME: &str = "my.perspective.3tched.com";
/// The distribution CA bundle. It must be owned by root and not writable by
/// anyone else, or no connection is made.
pub const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
pub const PROVIDER_PATH: &str = "/api/provider";
/// RFC 5705 label both ends use for the channel's exporter.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-3tched-provider-v1";
pub const EXPORTER_BYTES: usize = 32;
/// Each of the TLS+upgrade and the proof exchange is bounded separately.
pub const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);
pub const PROOF_TIMEOUT: Duration = Duration::from_secs(5);

/// Trust anchors read only from a root-owned bundle no one else can change.
pub fn root_store(bundle: &Path) -> Result<rustls::RootCertStore> {
    let meta = std::fs::metadata(bundle).with_context(|| format!("{} is unreadable", bundle.display()))?;
    ensure!(meta.is_file(), "{} is not a regular file", bundle.display());
    ensure!(meta.uid() == 0, "{} is not owned by root", bundle.display());
    ensure!(meta.mode() & 0o022 == 0, "{} is writable by group or others", bundle.display());
    let pem = std::fs::read(bundle)?;
    let mut store = rustls::RootCertStore::empty();
    for certificate in rustls_pemfile::certs(&mut pem.as_slice()) {
        store.add(certificate.context("unreadable certificate in the CA bundle")?)?;
    }
    ensure!(!store.is_empty(), "{} holds no trust anchors", bundle.display());
    Ok(store)
}

pub fn client_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("default protocol versions are supported")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}

/// The exact client request: one subprotocol, no origin, no extensions.
pub fn upgrade_request(protocol: Subprotocol) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    let mut request = format!("wss://{DOOR_NAME}{PROVIDER_PATH}").into_client_request()?;
    request
        .headers_mut()
        .insert("sec-websocket-protocol", HeaderValue::from_static(protocol.name()));
    Ok(request)
}

fn websocket_config(protocol: Subprotocol) -> WebSocketConfig {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(protocol.message_limit());
    config.max_frame_size = Some(protocol.message_limit());
    config
}

/// One attached-or-attaching provider channel over the door.
pub struct ProviderSocket {
    socket: WebSocketStream<TlsStream<TcpStream>>,
    channel: Channel,
    exporter: [u8; EXPORTER_BYTES],
}

impl ProviderSocket {
    /// TCP, TLS to [`DOOR_NAME`] and the upgrade, all within [`UPGRADE_TIMEOUT`].
    pub async fn connect(
        door: SocketAddr,
        protocol: Subprotocol,
        config: Arc<rustls::ClientConfig>,
        keys: Keys,
    ) -> Result<Self> {
        tokio::time::timeout(UPGRADE_TIMEOUT, Self::open(door, protocol, config, keys))
            .await
            .context("the door did not accept the provider upgrade in time")?
    }

    async fn open(door: SocketAddr, protocol: Subprotocol, config: Arc<rustls::ClientConfig>, keys: Keys) -> Result<Self> {
        let tcp = TcpStream::connect(door).await?;
        let name = rustls::pki_types::ServerName::try_from(DOOR_NAME)?;
        let tls = TlsConnector::from(config).connect(name, tcp).await?;
        let mut exporter = [0u8; EXPORTER_BYTES];
        tls.get_ref().1.export_keying_material(&mut exporter, EXPORTER_LABEL, None)?;
        let (socket, response) = tokio_tungstenite::client_async_with_config(
            upgrade_request(protocol)?,
            tls,
            Some(websocket_config(protocol)),
        )
        .await?;
        let headers = response.headers();
        let selected: Vec<_> = headers.get_all("sec-websocket-protocol").iter().collect();
        ensure!(
            selected.len() == 1 && selected[0] == protocol.name(),
            "the door did not select exactly {}",
            protocol.name()
        );
        ensure!(headers.get("sec-websocket-extensions").is_none(), "the door negotiated an extension");
        Ok(Self { socket, channel: Channel::provider(protocol, keys), exporter })
    }

    /// This connection's own exporter, never one supplied by the peer.
    pub fn exporter(&self) -> &[u8; EXPORTER_BYTES] {
        &self.exporter
    }

    pub fn channel(&self) -> &Channel {
        &self.channel
    }

    /// The next record, after every envelope check. Control frames carry no
    /// application data; text and anything else ends the channel.
    pub async fn receive(&mut self) -> Result<Record> {
        loop {
            match self.socket.next().await.context("the door closed the channel")?? {
                Message::Binary(bytes) => return Ok(self.channel.receive(&bytes)?),
                Message::Ping(payload) | Message::Pong(payload) if payload.is_empty() => continue,
                Message::Close(_) => bail!("the door closed the channel"),
                _ => bail!("the door sent a message this protocol does not carry"),
            }
        }
    }

    /// Wait for the opening challenge, bounded by [`PROOF_TIMEOUT`].
    pub async fn challenge(&mut self) -> Result<Record> {
        let record = tokio::time::timeout(PROOF_TIMEOUT, self.receive())
            .await
            .context("no challenge in time")??;
        ensure!(record.kind == Kind::Challenge, "the first record was not a challenge");
        Ok(record)
    }

    pub async fn send(&mut self, kind: Kind, body: Map<String, Value>) -> Result<()> {
        let bytes = self.channel.send(kind, body).map_err(anyhow::Error::from)?;
        self.socket.send(Message::Binary(bytes)).await?;
        Ok(())
    }

    pub async fn close(mut self) {
        let _ = self.socket.close(None).await;
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_root_owned_unwritable_bundle_is_trusted() {
        let dir = std::env::temp_dir().join(format!("ldi-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle = dir.join("ca.pem");
        let cert = rcgen::generate_simple_self_signed(vec!["test".into()]).unwrap();
        std::fs::write(&bundle, cert.cert.pem()).unwrap();
        // Owned by the test user, not root: refused whoever runs this.
        let refused = root_store(&bundle);
        if nix_uid_is_root() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(root_store(&bundle).is_err());
            std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(root_store(&bundle).is_ok());
        } else {
            assert!(refused.unwrap_err().to_string().contains("not owned by root"));
        }
        assert!(root_store(&dir.join("missing.pem")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn nix_uid_is_root() -> bool {
        std::fs::metadata("/proc/self").map(|meta| meta.uid() == 0).unwrap_or(false)
    }

    #[test]
    fn the_upgrade_names_one_subprotocol_and_nothing_else() {
        for protocol in [Subprotocol::App, Subprotocol::Executor] {
            let request = upgrade_request(protocol).unwrap();
            assert_eq!(request.uri().host(), Some(DOOR_NAME));
            assert_eq!(request.uri().path(), PROVIDER_PATH);
            let offered: Vec<_> = request.headers().get_all("sec-websocket-protocol").iter().collect();
            assert_eq!(offered, [protocol.name()]);
            assert!(request.headers().get("origin").is_none());
            assert!(request.headers().get("sec-websocket-extensions").is_none());
            assert_eq!(websocket_config(protocol).max_message_size, Some(protocol.message_limit()));
        }
    }
}
