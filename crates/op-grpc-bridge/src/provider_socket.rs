//! The identity door's Linux provider boundary (design §3). Exactly one of
//! the two versioned subprotocols, never from a browser, no extensions and
//! bounded frames. The upgrade itself grants nothing: the connection is
//! attached only by `challenge → proof → attached` through the mounted gate
//! on this exact carrier, and only the host bridge decides each step.

use std::path::Path;

use axum::{
    Router,
    extract::Request,
    http::{HeaderName, HeaderValue, Method, StatusCode, Version, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures::{FutureExt, SinkExt, StreamExt};
use hyper::{body::Body as _, upgrade::OnUpgrade};
use hyper_util::rt::TokioIo;
use op_linux_desktop::{
    transport::{PROOF_TIMEOUT, PROVIDER_PATH, UPGRADE_TIMEOUT},
    wire::{self, CONTROL_LIMIT, Subprotocol},
};
use serde_json::{Value, json};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::derive_accept_key,
        protocol::{Role, WebSocketConfig},
    },
};

use crate::tls_door::{ConnectionShutdown, MountedBrowser};

const CARRIER: &str = "browser_carrier";
pub(super) const BEGIN: &str = "begin_provider_attachment";
pub(super) const COMPLETE: &str = "complete_provider_attachment";
const ACKNOWLEDGE: &str = "acknowledge_provider_revocation";

type Socket = WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>;

pub(super) fn install(app: Router) -> Router {
    app.route(PROVIDER_PATH, axum::routing::get(|request: Request| async move {
        let (upgrade, response, browser, mut shutdown, protocol) = match pending(request) {
            Ok(pending) => pending,
            Err(status) => return (status, [(header::CACHE_CONTROL, "no-store")]).into_response(),
        };
        // Dropping this task on shutdown releases the transport even while
        // the provider is idle.
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {}
                _ = attach(upgrade, browser, protocol) => {}
            }
        });
        response
    }))
}

async fn attach(upgrade: OnUpgrade, browser: MountedBrowser, protocol: Subprotocol) {
    let Ok(Ok(stream)) = tokio::time::timeout(UPGRADE_TIMEOUT, upgrade).await else { return };
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(protocol.message_limit());
    config.max_frame_size = Some(protocol.message_limit());
    let mut socket = WebSocketStream::from_raw_socket(TokioIo::new(stream), Role::Server, Some(config)).await;
    if let Err(error) = serve(&mut socket, browser, protocol).await {
        tracing::debug!(error = %format!("{error:#}"), "provider attachment ended");
    }
    let _ = socket.close(None).await;
}

async fn serve(socket: &mut Socket, browser: MountedBrowser, protocol: Subprotocol) -> anyhow::Result<()> {
    // The door's own exporter for this TLS session, never the provider's claim.
    let exporter = browser.exporter().ok_or_else(|| anyhow::anyhow!("no TLS exporter for this carrier"))?;
    let begun = mounted(browser.clone(), BEGIN, json!({ "subprotocol": protocol.name() })).await?;
    let attachment_id = text(&begun, "attachment_id")?;
    socket.send(Message::Binary(wire::parse_bytes(&text(&begun, "challenge")?)?)).await?;
    let proof = tokio::time::timeout(PROOF_TIMEOUT, next_record(socket))
        .await
        .map_err(|_| anyhow::anyhow!("no provider proof in time"))??;
    anyhow::ensure!(proof.len() <= CONTROL_LIMIT, "the provider proof is over the control limit");
    let completed = mounted(browser.clone(), COMPLETE, json!({
        "attachment_id": attachment_id,
        "proof": wire::encode_bytes(&proof),
        "exporter": wire::encode_bytes(&exporter),
    }))
    .await?;
    socket.send(Message::Binary(wire::parse_bytes(&text(&completed, "attached")?)?)).await?;
    if completed["expect_ack"].as_bool() == Some(true) {
        let ack = tokio::time::timeout(PROOF_TIMEOUT, next_record(socket))
            .await
            .map_err(|_| anyhow::anyhow!("no revocation acknowledgement in time"))??;
        anyhow::ensure!(ack.len() <= CONTROL_LIMIT, "the acknowledgement is over the control limit");
        mounted(browser.clone(), ACKNOWLEDGE, json!({
            "attachment_id": attachment_id,
            "ack": wire::encode_bytes(&ack),
        }))
        .await?;
    }
    // Reconciliation only, or anything unclear: close.
    if completed["close"].as_bool() != Some(false) {
        return Ok(());
    }
    relay(socket, browser, protocol).await
}

/// Attached: this connection's records cross its own provider stream. The
/// door frames and carries them and decides nothing; the bridge verifies,
/// correlates and ends the stream.
async fn relay(socket: &mut Socket, mut browser: MountedBrowser, protocol: Subprotocol) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let stream = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let mount = crate::container_ui::open_own_mount(Path::new(crate::container_ui::UI_MOUNT))?;
        let stream = protocol
            .stream()
            .ok_or_else(|| anyhow::anyhow!("{} rides no provider stream", protocol.name()))?;
        Ok(mount.accept_duplex(CARRIER, stream)?)
    })
    .await??;
    let limit = protocol.message_limit();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (records, mut outbound) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let pump = tokio::spawn(async move {
        loop {
            let mut header = [0u8; 4];
            if reader.read_exact(&mut header).await.is_err() {
                return;
            }
            let len = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
            if len == 0 || len > limit {
                return;
            }
            let mut record = vec![0; len];
            if reader.read_exact(&mut record).await.is_err() || records.send(record).await.is_err() {
                return;
            }
        }
    });
    let relayed = async {
        loop {
            tokio::select! {
                biased;
                _ = browser.cancelled() => return Ok(()),
                record = outbound.recv() => match record {
                    Some(record) => socket.send(Message::Binary(record)).await?,
                    // The bridge ended this channel.
                    None => return Ok(()),
                },
                incoming = socket.next() => match incoming {
                    Some(Ok(Message::Binary(record))) => {
                        anyhow::ensure!(!record.is_empty() && record.len() <= limit, "a provider record is over its limit");
                        writer.write_all(&u32::try_from(record.len())?.to_be_bytes()).await?;
                        writer.write_all(&record).await?;
                        writer.flush().await?;
                    }
                    Some(Ok(Message::Ping(payload) | Message::Pong(payload))) if payload.is_empty() => {}
                    _ => return Ok(()),
                },
            }
        }
    }
    .await;
    pump.abort();
    let _ = writer.shutdown().await;
    relayed
}

async fn next_record(socket: &mut Socket) -> anyhow::Result<Vec<u8>> {
    loop {
        match socket.next().await.ok_or_else(|| anyhow::anyhow!("the provider closed"))?? {
            Message::Binary(bytes) => return Ok(bytes),
            Message::Ping(payload) | Message::Pong(payload) if payload.is_empty() => {}
            _ => anyhow::bail!("the provider sent a message this protocol does not carry"),
        }
    }
}

/// One attachment step through this carrier's own descriptor. Mount work
/// blocks, so it runs off the executor.
pub(super) async fn mounted(browser: MountedBrowser, method: &'static str, arguments: Value) -> anyhow::Result<Value> {
    let receipt = tokio::task::spawn_blocking(move || {
        let mount = crate::container_ui::open_own_mount(Path::new(crate::container_ui::UI_MOUNT))?;
        browser.attach_provider(&mount, method, arguments)
    })
    .await??;
    attachment_output(&receipt)
}

/// The call file's terminal document is the mounted `CallReceipt`, whose
/// `result` is the engine's `MethodExecutionReceipt`; the method's own output
/// (`attachment_id`, `challenge`, `attached`) is that receipt's `result`.
fn attachment_output(receipt: &Value) -> anyhow::Result<Value> {
    receipt
        .get("result")
        .and_then(|engine| engine.get("result"))
        .filter(|result| result.is_object())
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("the provider attachment has no result"))
}

pub(super) fn text(value: &Value, field: &str) -> anyhow::Result<String> {
    value[field].as_str().map(str::to_owned).ok_or_else(|| anyhow::anyhow!("attachment result has no {field}"))
}

type Pending = (OnUpgrade, Response, MountedBrowser, ConnectionShutdown, Subprotocol);

fn pending(mut request: Request) -> Result<Pending, StatusCode> {
    let (headers, protocol) = handshake(&request)?;
    let extensions = request.extensions_mut();
    let upgrade = extensions.remove::<OnUpgrade>().ok_or(StatusCode::BAD_REQUEST)?;
    let browser = extensions.remove::<MountedBrowser>().ok_or(StatusCode::FORBIDDEN)?;
    let mut shutdown = extensions.remove::<ConnectionShutdown>().ok_or(StatusCode::FORBIDDEN)?;
    if shutdown.cancelled().now_or_never().is_some() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if browser.exporter().is_none() {
        return Err(StatusCode::FORBIDDEN);
    }
    let response = (StatusCode::SWITCHING_PROTOCOLS, headers).into_response();
    Ok((upgrade, response, browser, shutdown, protocol))
}

/// The provider handshake is closed: no origin, fetch metadata, cookie,
/// credential, extension or second subprotocol, so a browser cannot upgrade
/// into provider authority.
fn handshake(request: &Request) -> Result<([(HeaderName, HeaderValue); 4], Subprotocol), StatusCode> {
    let uri = request.uri();
    if request.method() != Method::GET || request.version() != Version::HTTP_11
        || uri.scheme().is_some() || uri.authority().is_some()
        || uri.path_and_query().map(|target| target.as_str()) != Some(PROVIDER_PATH)
        || !request.body().is_end_stream() || request.body().size_hint().exact() != Some(0)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let headers = request.headers();
    for name in headers.keys() {
        if headers.get_all(name).iter().nth(1).is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let permitted = match name.as_str() {
            "host" | "connection" | "upgrade" | "sec-websocket-key" | "sec-websocket-version"
            | "sec-websocket-protocol" | "user-agent" => true,
            "content-length" => headers[name].as_bytes() == b"0",
            _ => false,
        };
        if !permitted {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let required = |name: HeaderName| headers.get(name).ok_or(StatusCode::BAD_REQUEST);
    let connection = required(header::CONNECTION)?.as_bytes();
    if !connection.split(|byte| *byte == b',').any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
        || !required(header::UPGRADE)?.as_bytes().eq_ignore_ascii_case(b"websocket")
        || required(header::SEC_WEBSOCKET_VERSION)?.as_bytes() != b"13"
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let offered = required(header::SEC_WEBSOCKET_PROTOCOL)?.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    let protocol = Subprotocol::from_name(offered).ok_or(StatusCode::BAD_REQUEST)?;
    let key = required(header::SEC_WEBSOCKET_KEY)?.as_bytes();
    if key.len() != 24 || !matches!(STANDARD.decode_slice(key, &mut [0u8; 18]), Ok(16)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let accept = HeaderValue::from_str(&derive_accept_key(key)).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok((
        [
            (header::UPGRADE, HeaderValue::from_static("websocket")),
            (header::CONNECTION, HeaderValue::from_static("Upgrade")),
            (header::SEC_WEBSOCKET_ACCEPT, accept),
            (header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(protocol.name())),
        ],
        protocol,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    fn request(extra: &[(&str, &str)], protocol: &str) -> Request {
        let mut builder = axum::http::Request::builder()
            .method(Method::GET)
            .uri(PROVIDER_PATH)
            .header("host", "my.perspective.3tched.com")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", STANDARD.encode([7u8; 16]))
            .header("sec-websocket-protocol", protocol);
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        builder.body(Body::empty()).unwrap()
    }

    #[test]
    fn attachment_output_is_the_method_result_inside_the_engine_receipt() {
        let receipt = json!({
            "plugin_id": "browser_carrier",
            "method": "begin_provider_attachment",
            "subid": "mut.browser_carrier.begin_provider_attachment@v1",
            "result": {
                "success": true,
                "outcome": "completed",
                "plugin_id": "browser_carrier",
                "method": "begin_provider_attachment",
                "result": { "attachment_id": "a-1", "challenge": "Y2hhbGxlbmdl" },
            },
        });
        let output = attachment_output(&receipt).unwrap();
        assert_eq!(text(&output, "attachment_id").unwrap(), "a-1");
        assert_eq!(text(&output, "challenge").unwrap(), "Y2hhbGxlbmdl");
        // The engine receipt itself is not the method output.
        let engine_only = json!({ "result": { "attachment_id": "a-1" } });
        assert!(attachment_output(&engine_only).is_err());
    }

    #[test]
    fn only_a_non_browser_upgrade_to_one_subprotocol_is_accepted() {
        let (headers, protocol) = handshake(&request(&[], "3tched.executor.v1")).unwrap();
        assert!(matches!(protocol, Subprotocol::Executor));
        assert_eq!(headers[3].1.as_bytes(), b"3tched.executor.v1");
        assert!(matches!(handshake(&request(&[], "3tched.app.v1")), Ok((_, Subprotocol::App))));
        for protocol in ["3tched.desktop.v1", "3tched.app.v1, 3tched.executor.v1", "3tched.app.v2"] {
            assert_eq!(handshake(&request(&[], protocol)).unwrap_err(), StatusCode::BAD_REQUEST);
        }
        for browser in [
            ("origin", "https://my.perspective.3tched.com"),
            ("sec-fetch-mode", "websocket"),
            ("cookie", "a=b"),
            ("sec-websocket-extensions", "permessage-deflate"),
            ("authorization", "Bearer x"),
        ] {
            assert_eq!(handshake(&request(&[browser], "3tched.app.v1")).unwrap_err(), StatusCode::FORBIDDEN);
        }
    }
}
