//! TLS door for HTTP callers (used by `op-web`): PEM identity plus an
//! upgrade-capable TCP server. Ported from the legacy bridge `server.rs`;
//! tonic's `Identity` hides the key and its HTTP/1 transport drops upgraded
//! connections, so the TCP door configures rustls from the same PEM pair.

use std::convert::Infallible;
use std::fs::OpenOptions;
use std::io::{BufReader, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;
use tonic::transport::server::TcpConnectInfo;
use tower::Service;

/// Keep the selected PEM pair available to the upgrade-capable TCP server.
#[derive(Clone)]
pub struct PemIdentity {
    cert: Vec<u8>,
    key: Vec<u8>,
}

impl std::fmt::Debug for PemIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PemIdentity([redacted])")
    }
}

impl PemIdentity {
    pub fn from_pem(cert: impl AsRef<[u8]>, key: impl AsRef<[u8]>) -> Self {
        Self {
            cert: cert.as_ref().to_vec(),
            key: key.as_ref().to_vec(),
        }
    }

    /// Load the deployed identity without following a symlink or accepting
    /// an identity that another account can replace through file writes.
    pub fn from_root_owned_files(
        cert: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            cert: read_identity_file(cert.as_ref(), false)?,
            key: read_identity_file(key.as_ref(), true)?,
        })
    }

    pub fn server_config(&self) -> anyhow::Result<Arc<rustls::ServerConfig>> {
        let certs = rustls_pemfile::certs(&mut BufReader::new(self.cert.as_slice()))
            .collect::<Result<Vec<_>, _>>()?;
        anyhow::ensure!(!certs.is_empty(), "TCP TLS certificate chain is empty");
        let key = rustls_pemfile::private_key(&mut BufReader::new(self.key.as_slice()))?
            .ok_or_else(|| anyhow::anyhow!("TCP TLS private key is missing"))?;
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            crate::runtime_tls::provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
        config.alpn_protocols = crate::runtime_tls::alpn_protocols();
        Ok(Arc::new(config))
    }
}

/// Build a server configuration whose certificate resolver reopens the
/// protected identity files for each new TLS handshake.  Startup fails unless
/// the initial pair is usable; after that, a partially written or otherwise
/// invalid replacement leaves the last-known-good pair active.
pub(crate) fn reloading_server_config(
    cert: impl AsRef<Path>,
    key: impl AsRef<Path>,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(crate::runtime_tls::provider());
    let resolver = Arc::new(ReloadingServerCert::new(
        cert.as_ref().to_path_buf(),
        key.as_ref().to_path_buf(),
        provider.clone(),
    )?);
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = crate::runtime_tls::alpn_protocols();
    Ok(Arc::new(config))
}

struct ReloadingServerCert {
    cert_path: PathBuf,
    key_path: PathBuf,
    provider: Arc<rustls::crypto::CryptoProvider>,
    last_good: Mutex<LastKnownGood>,
}

struct LastKnownGood {
    certified_key: Arc<rustls::sign::CertifiedKey>,
    last_failure: Option<String>,
}

impl ReloadingServerCert {
    fn new(
        cert_path: PathBuf,
        key_path: PathBuf,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> anyhow::Result<Self> {
        let certified_key = load_root_owned_certified_key(&cert_path, &key_path, &provider)?;
        Ok(Self {
            cert_path,
            key_path,
            provider,
            last_good: Mutex::new(LastKnownGood {
                certified_key,
                last_failure: None,
            }),
        })
    }
}

impl std::fmt::Debug for ReloadingServerCert {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ReloadingServerCert([protected identity files])")
    }
}

impl rustls::server::ResolvesServerCert for ReloadingServerCert {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // Keep the read/validation/swap in one critical section.  Otherwise a
        // slow handshake that read the old files could overwrite a newer pair
        // installed by a concurrent handshake.
        let mut last_good = self
            .last_good
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match load_root_owned_certified_key(&self.cert_path, &self.key_path, &self.provider) {
            Ok(candidate) => {
                let certificate_changed = candidate.cert != last_good.certified_key.cert;
                last_good.certified_key = candidate;
                last_good.last_failure = None;
                if certificate_changed {
                    tracing::info!("reloaded protected guest TLS identity");
                }
            }
            Err(error) => {
                let error = format!("{error:#}");
                if last_good.last_failure.as_deref() != Some(error.as_str()) {
                    tracing::warn!(
                        error = %error,
                        "guest TLS identity reload refused; retaining last-known-good pair"
                    );
                    last_good.last_failure = Some(error);
                }
            }
        }
        Some(last_good.certified_key.clone())
    }
}

fn load_root_owned_certified_key(
    cert_path: &Path,
    key_path: &Path,
    provider: &rustls::crypto::CryptoProvider,
) -> anyhow::Result<Arc<rustls::sign::CertifiedKey>> {
    let shared_bundle = cert_path == key_path;
    let cert = read_identity_file(cert_path, shared_bundle)?;
    let key_storage;
    let key = if shared_bundle {
        cert.as_slice()
    } else {
        key_storage = read_identity_file(key_path, true)?;
        key_storage.as_slice()
    };
    let certs = rustls_pemfile::certs(&mut BufReader::new(cert.as_slice()))
        .collect::<Result<Vec<_>, _>>()?;
    anyhow::ensure!(!certs.is_empty(), "TCP TLS certificate chain is empty");
    let key = rustls_pemfile::private_key(&mut BufReader::new(key))?
        .ok_or_else(|| anyhow::anyhow!("TCP TLS private key is missing"))?;
    Ok(Arc::new(rustls::sign::CertifiedKey::from_der(
        certs, key, provider,
    )?))
}

fn read_identity_file(path: &Path, private: bool) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening TLS identity file {}", path.display()))?;
    let metadata = file.metadata()?;
    let forbidden_mode = if private { 0o077 } else { 0o022 };
    anyhow::ensure!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.nlink() == 1
            && metadata.mode() & forbidden_mode == 0,
        "TLS identity file must be a protected root-owned regular file: {}",
        path.display(),
    );
    const MAX_PEM_BYTES: u64 = 1024 * 1024;
    anyhow::ensure!(
        metadata.len() <= MAX_PEM_BYTES,
        "TLS identity file exceeds its size bound"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_PEM_BYTES + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_PEM_BYTES,
        "TLS identity file exceeds its size bound"
    );
    Ok(bytes)
}

/// Passed to upgraded connections, which outlive Hyper's HTTP connection.
#[derive(Clone)]
pub(crate) struct ConnectionShutdown(watch::Receiver<bool>);

impl ConnectionShutdown {
    pub(crate) fn new(receiver: watch::Receiver<bool>) -> Self {
        Self(receiver)
    }

    pub(crate) async fn cancelled(&mut self) {
        let already_stopping = *self.0.borrow_and_update();
        if !already_stopping {
            let _ = self.0.changed().await;
        }
    }
}

/// Serve `app` over TLS, retaining the existing indefinitely-running API.
pub async fn serve_upgradeable_tcp(
    listener: tokio::net::TcpListener,
    tls: Arc<rustls::ServerConfig>,
    app: Router,
) -> anyhow::Result<()> {
    serve_upgradeable_tcp_with_shutdown(listener, tls, app, std::future::pending()).await
}

const MAX_CONNECTIONS: usize = 512;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Kernel TCP metadata attached only when the accepted stream is a real TCP
/// connection. Other duplex carriers must not invent peer or local addresses.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TcpMetadata {
    pub(crate) peer: std::net::SocketAddr,
    pub(crate) local_addr: std::net::SocketAddr,
}

/// Only the mounted accept branch can construct this request extension.
/// The carrier itself is weak: retaining a request cannot retain authority.
#[derive(Clone)]
pub(crate) struct MountedBrowser {
    carrier: _3tched_fs::mounted::BrowserCarrier,
    negotiated: Option<_3tched_fs::mounted::NegotiatedTls>,
    /// The door's own RFC 5705 exporter for this exact TLS session.
    exporter: Option<[u8; op_linux_desktop::transport::EXPORTER_BYTES]>,
    shutdown: ConnectionShutdown,
}

impl MountedBrowser {
    pub(crate) fn read_tls(
        &self, mount: &_3tched_fs::mounted::MountedNamespace,
    ) -> anyhow::Result<serde_json::Value> {
        anyhow::ensure!(!*self.shutdown.0.borrow() && self.shutdown.0.has_changed().is_ok(),
            "mounted connection shutting down");
        let info = self.negotiated.ok_or_else(|| anyhow::anyhow!("TLS selection unavailable"))?;
        mount.read_tls_connection(&self.carrier, info)
    }

    pub(crate) async fn cancelled(&mut self) {
        self.shutdown.cancelled().await;
    }

    pub(crate) fn limits(&self) -> (u64, u64) {
        self.carrier.limits()
    }

    pub(crate) fn desktop_action_carrier(&self) -> anyhow::Result<&_3tched_fs::mounted::BrowserCarrier> {
        anyhow::ensure!(!*self.shutdown.0.borrow() && self.shutdown.0.has_changed().is_ok(),
            "mounted connection shutting down");
        Ok(&self.carrier)
    }

    /// The exclusive confirmations selection, delivered to this connection.
    pub(crate) fn confirmations(
        &self, mount: &_3tched_fs::mounted::MountedNamespace,
    ) -> anyhow::Result<_3tched_fs::publication::Request> {
        anyhow::ensure!(!*self.shutdown.0.borrow() && self.shutdown.0.has_changed().is_ok(),
            "mounted connection shutting down");
        mount.confirmations_selection(&self.carrier)
    }

    /// One human decision, through this connection's own descriptor.
    pub(crate) fn decide(
        &self, mount: &_3tched_fs::mounted::MountedNamespace, arguments: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        anyhow::ensure!(!*self.shutdown.0.borrow() && self.shutdown.0.has_changed().is_ok(),
            "mounted connection shutting down");
        mount.decide_ui_proposal(&self.carrier, arguments)
    }

    /// The door's independently derived exporter for this connection.
    pub(crate) fn exporter(&self) -> Option<[u8; op_linux_desktop::transport::EXPORTER_BYTES]> {
        self.exporter
    }

    /// One provider attachment step, through this connection's own descriptor.
    pub(crate) fn attach_provider(
        &self, mount: &_3tched_fs::mounted::MountedNamespace, method: &str, arguments: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        anyhow::ensure!(!*self.shutdown.0.borrow() && self.shutdown.0.has_changed().is_ok(),
            "mounted connection shutting down");
        mount.attach_provider(&self.carrier, method, arguments)
    }

    /// Discovery and the descriptor rendezvous are blocking mount work.
    pub(crate) fn bind_desktop(&self) -> anyhow::Result<(
        _3tched_fs::mounted::DesktopCall,
        _3tched_fs::mounted::DesktopGuard,
    )> {
        let mount = crate::container_ui::open_own_mount(Path::new(crate::container_ui::UI_MOUNT))?;
        anyhow::ensure!(!*self.shutdown.0.borrow() && self.shutdown.0.has_changed().is_ok(),
            "mounted connection shutting down");
        mount.bind_desktop(&self.carrier)
    }
}

enum Accepted {
    Tcp(TcpMetadata),
    Mounted(_3tched_fs::mounted::BrowserCarrier),
}

/// Hyper moves the transport, not the request, into `Upgraded`. Account for
/// it until the last byte stream is actually gone, even on failed upgrades.
struct PermittedIo<I> {
    inner: I,
    _permit: Arc<tokio::sync::OwnedSemaphorePermit>,
}

impl<I: AsyncRead + Unpin> AsyncRead for PermittedIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for PermittedIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serve one accepted duplex stream through the door's TLS and HTTP stack.
async fn serve_upgradeable_stream<I>(
    stream: I,
    accepted: Accepted,
    acceptor: TlsAcceptor,
    app: Router,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
    mut shutdown: ConnectionShutdown,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return,
        handshake = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(stream)) => match handshake {
            Ok(Ok(tls)) => tls,
            _ => return,
        },
    };
    let negotiated = crate::runtime_tls::negotiated(tls.get_ref().1);
    let exporter = tls.get_ref().1
        .export_keying_material(
            [0u8; op_linux_desktop::transport::EXPORTER_BYTES],
            op_linux_desktop::transport::EXPORTER_LABEL,
            None,
        )
        .ok();
    // The desktop mount proves itself over its own label on the same session.
    let mount_exporter = tls.get_ref().1
        .export_keying_material(
            [0u8; op_linux_desktop::transport::EXPORTER_BYTES],
            op_linux_desktop::mount::MOUNT_EXPORTER_LABEL,
            None,
        )
        .ok()
        .map(op_linux_desktop::mount::Exporter);
    let tls = PermittedIo { inner: tls, _permit: permit.clone() };
    let request_shutdown = shutdown.clone();
    let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
        let mut app = app.clone();
        let mut request = request.map(Body::new);
        match &accepted {
            Accepted::Tcp(tcp) => {
                request.extensions_mut().insert(ConnectInfo(tcp.peer));
                // tonic::Request::remote_addr() does not inspect Axum ConnectInfo.
                request.extensions_mut().insert(TcpConnectInfo {
                    local_addr: Some(tcp.local_addr),
                    remote_addr: Some(tcp.peer),
                });
            }
            Accepted::Mounted(carrier) => {
                request.extensions_mut().insert(MountedBrowser {
                    carrier: carrier.clone(),
                    negotiated,
                    exporter,
                    shutdown: request_shutdown.clone(),
                });
                if let Some(mount_exporter) = mount_exporter {
                    request.extensions_mut().insert(mount_exporter);
                }
                if let Some(mount_exporter) = mount_exporter {
                    request.extensions_mut().insert(mount_exporter);
                }
            }
        }
        request.extensions_mut().insert(permit.clone());
        request.extensions_mut().insert(request_shutdown.clone());
        async move {
            let response = app.call(request).await?;
            Ok::<_, Infallible>(response)
        }
    });
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10));
    builder.http2().max_concurrent_streams(128);
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(tls), service);
    tokio::pin!(connection);
    let result = tokio::select! {
        result = &mut connection => result,
        _ = shutdown.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        },
    };
    if let Err(error) = result {
        tracing::debug!(%error, "TCP door connection closed");
    }
}

/// Bound HTTP/1 upgrades and native HTTP/2 connections together, including
/// handshakes. Preserve streaming bodies, original metadata and kernel peer
/// addresses; stop accepting before draining on termination.
pub async fn serve_upgradeable_tcp_with_shutdown<F>(
    listener: tokio::net::TcpListener,
    tls: Arc<rustls::ServerConfig>,
    app: Router,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()>,
{
    serve_upgradeable_tcp_and_optional_duplex_with_shutdown(
        listener,
        tls,
        app,
        None,
        shutdown,
    )
    .await
}

/// Serve the same TLS/HTTP application from the container's loopback socket
/// and from its schema-derived 3tchedFS carrier.  Carrier bytes have no TCP
/// metadata: identity was fixed before the descriptor was accepted and must
/// never be reconstructed from an address or request field.
pub(crate) async fn serve_upgradeable_tcp_and_duplex_with_shutdown<F>(
    listener: tokio::net::TcpListener,
    tls: Arc<rustls::ServerConfig>,
    app: Router,
    duplex: tokio::sync::mpsc::Receiver<anyhow::Result<_3tched_fs::mounted::BrowserTls>>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()>,
{
    serve_upgradeable_tcp_and_optional_duplex_with_shutdown(
        listener,
        tls,
        app,
        Some(duplex),
        shutdown,
    )
    .await
}

async fn serve_upgradeable_tcp_and_optional_duplex_with_shutdown<F>(
    listener: tokio::net::TcpListener,
    tls: Arc<rustls::ServerConfig>,
    app: Router,
    mut duplex: Option<
        tokio::sync::mpsc::Receiver<anyhow::Result<_3tched_fs::mounted::BrowserTls>>,
    >,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()>,
{
    let local_addr = listener.local_addr()?;
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let acceptor = TlsAcceptor::from(tls);
    let (stop, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);

    let result = loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break Ok(()),
            finished = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = finished {
                    break Err(anyhow::anyhow!("TLS connection task failed: {error}"));
                }
            }
            // The shared carrier is checked before the optional loopback
            // listener so a busy local client cannot starve admitted browser
            // streams under this deliberately biased select.
            accepted = async {
                let permit = permits.clone().acquire_owned().await?;
                let stream = duplex
                    .as_mut()
                    .expect("duplex branch enabled without a receiver")
                    .recv()
                    .await
                    .ok_or_else(|| anyhow::anyhow!("mounted browser carrier stopped"))??;
                Ok::<_, anyhow::Error>((stream, permit))
            }, if duplex.is_some() => {
                let (stream, permit) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(error),
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                let shutdown = ConnectionShutdown::new(stopped.clone());
                connections.spawn(async move {
                    let (stream, carrier) = stream.into_parts();
                    serve_upgradeable_stream(
                        stream,
                        Accepted::Mounted(carrier),
                        acceptor,
                        app,
                        Arc::new(permit),
                        shutdown,
                    )
                    .await;
                });
            }
            accepted = async {
                let permit = permits.clone().acquire_owned().await?;
                let (stream, peer) = listener.accept().await?;
                Ok::<_, anyhow::Error>((stream, peer, permit))
            } => {
                let (stream, peer, permit) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(error),
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                let shutdown = ConnectionShutdown::new(stopped.clone());
                connections.spawn(async move {
                    serve_upgradeable_stream(
                        stream,
                        Accepted::Tcp(TcpMetadata { peer, local_addr }),
                        acceptor,
                        app,
                        Arc::new(permit),
                        shutdown,
                    )
                    .await;
                });
            }
        }
    };

    drop(listener);
    drop(duplex);
    stop.send_replace(true);
    let drained = tokio::time::timeout(DRAIN_TIMEOUT, async {
        while let Some(finished) = connections.join_next().await {
            if let Err(error) = finished {
                tracing::warn!(%error, "TLS connection task failed during shutdown");
            }
        }
        // Upgraded MQTT sockets retain their permit until their close completes.
        let _all = permits.acquire_many(MAX_CONNECTIONS as u32).await?;
        Ok::<_, anyhow::Error>(())
    })
    .await;
    if drained.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        anyhow::bail!("TLS door connections exceeded the graceful shutdown deadline");
    }
    drained??;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tls_preserves_tonic_peer_and_identity_metadata_and_drains_on_shutdown() {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let identity =
            PemIdentity::from_pem(certificate.cert.pem(), certificate.key_pair.serialize_pem());
        let app = Router::new().route(
            "/peer",
            axum::routing::get(|request: axum::extract::Request| async move {
                assert!(request.extensions().get::<MountedBrowser>().is_none());
                let request = tonic::Request::from_http(request);
                let assertion = request
                    .metadata()
                    .get_bin("x-oracle-identity-assertion-bin")
                    .unwrap()
                    .to_bytes()
                    .unwrap();
                assert_eq!(assertion.as_ref(), b"OIA1");
                request.remote_addr().unwrap().to_string()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let tls = identity.server_config().unwrap();
        let server = tokio::spawn(serve_upgradeable_tcp_with_shutdown(
            listener,
            tls,
            app,
            async {
                let _ = stopped.await;
            },
        ));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.cert.der().clone()).unwrap();
        let client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let actual_peer = tcp.local_addr().unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client_tls))
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let client = tokio::spawn(connection);
        let response = sender
            .send_request(
                hyper::Request::builder()
                    .uri("/peer")
                    .header("host", "localhost")
                    .header("x-oracle-identity-assertion-bin", "T0lBMQ==")
                    .header("x-forwarded-for", "203.0.113.1")
                    .body(tonic::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(Body::new(response.into_body()), 128)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), actual_peer.to_string().as_bytes());
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        client.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn transport_retains_permit_even_after_the_upgrade_request_is_dropped() {
        let limit = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = Arc::new(limit.clone().acquire_owned().await.unwrap());
        let (inner, peer) = tokio::io::duplex(16);
        let transport = PermittedIo { inner, _permit: permit.clone() };
        drop(permit);
        assert!(limit.try_acquire().is_err());
        drop(peer);
        drop(transport);
        assert_eq!(limit.available_permits(), 1);
    }

    #[tokio::test]
    async fn shutdown_does_not_wait_for_unfinished_tls_handshake() {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let identity =
            PemIdentity::from_pem(certificate.cert.pem(), certificate.key_pair.serialize_pem());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_upgradeable_tcp_with_shutdown(
            listener,
            identity.server_config().unwrap(),
            Router::new(),
            async {
                let _ = stopped.await;
            },
        ));
        let _unfinished = tokio::net::TcpStream::connect(addr).await.unwrap();
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
