//! The mounted guest door's private RFC 6455 boundary. A completed upgrade
//! conveys transport only; the consumer still has to bind and admit the call.

use std::{
    future::Future,
    sync::{Arc, atomic::{AtomicBool, Ordering}},
    time::Duration,
};

use anyhow::Context;
use axum::{
    Router,
    extract::Request,
    http::{HeaderName, HeaderValue, Method, StatusCode, Version, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures::{FutureExt, SinkExt, StreamExt};
use hyper::{body::Body as _, upgrade::{OnUpgrade, Upgraded}};
use hyper_util::rt::TokioIo;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
};

use _3tched_fs::mounted::DesktopPhase;
use crate::{
    container_ui::WorkspaceOrigin,
    desktop_wire::{Display, Limits, PROTOCOL, State, Tab, Wire},
    desktop_workspace::{agent::{self, Attachment, OpenEnd}, stream},
    tls_door::{ConnectionShutdown, MountedBrowser},
};

const PATH: &str = "/api/desktop";
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) type Socket = WebSocketStream<TokioIo<Upgraded>>;

/// Require the caller to supply the entire lifetime of the guarded viewer.
/// The guest door must install this before its pinned-origin layer. There
/// is intentionally no route in the chat-only application.
pub(super) fn install<F, Fut>(app: Router, consume: F) -> Router
where
    F: Fn(Socket, MountedBrowser, Limits) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    app.route(PATH, axum::routing::get(move |request: Request| {
        let consume = consume.clone();
        async move {
            let Pending { upgrade, response, browser, limits, shutdown } = match pending(request) {
                Ok(pending) => pending,
                Err(status) => return (status, [(header::CACHE_CONTROL, "no-store")]).into_response(),
            };
            // PermittedIo is inside Upgraded. Dropping this task's future on
            // shutdown releases the transport even when the viewer is idle.
            tokio::spawn(until_shutdown(shutdown, async move {
                let Ok(Ok(stream)) = tokio::time::timeout(UPGRADE_TIMEOUT, upgrade).await else {
                    return;
                };
                let socket = WebSocketStream::from_raw_socket(
                    TokioIo::new(stream), Role::Server, Some(limits.websocket()),
                ).await;
                consume(socket, browser, limits).await;
            }));
            response
        }
    }))
}

async fn until_shutdown(mut shutdown: ConnectionShutdown, work: impl Future<Output = ()>) {
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => {}
        _ = work => {}
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Bind the upgraded carrier to `browser_desktop.open`, hand the guard to the
/// agent after Prepare, and bridge SpecStream JSON Patches and catalog actions.
pub(super) async fn serve(mut socket: Socket, browser: MountedBrowser, limits: Limits) {
    let mut wire = Wire::new(limits);
    if report(&mut socket, &mut wire, State::Starting).await.is_err() {
        return;
    }
    let (call, guard) = match browser.bind_desktop() {
        Ok(bound) => bound,
        Err(_) => {
            let _ = report(&mut socket, &mut wire, State::Unavailable).await;
            return;
        }
    };
    let opened = tokio::time::Instant::now();
    let cancel = Arc::new(AtomicBool::new(false));
    let _stop = CancelOnDrop(cancel.clone());
    let flag = cancel.clone();
    let worker = tokio::task::spawn_blocking(move || call.submit_until(&flag));
    let end = agent::handoff(
        guard,
        opened,
        async move { worker.await.context("desktop open worker lost")? },
        async |attachment| hold(&mut socket, &mut wire, attachment).await,
    ).await;
    let state = match end {
        Ok(()) => State::Disconnected,
        Err(OpenEnd::Refused(reason)) => State::from(reason),
        Err(OpenEnd::Unknown) => State::OutcomeUnknown,
    };
    let _ = report(&mut socket, &mut wire, state).await;
}

async fn report(socket: &mut Socket, wire: &mut Wire, state: State) -> Result<(), ()> {
    let mut bytes = Vec::new();
    wire.encode(0, Display::State(state), &mut bytes).map_err(|_| ())?;
    socket.send(Message::Binary(bytes)).await.map_err(|_| ())
}

async fn hold(socket: &mut Socket, wire: &mut Wire, attachment: Attachment<'_>) -> anyhow::Result<()> {
    if report(socket, wire, State::Ready).await.is_err() {
        return Ok(());
    }
    let mut out = Vec::new();
    loop {
        tokio::select! {
            biased;
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(message)) => match wire.decode(&message) {
                        Ok(Tab::Disconnect) | Err(_) => return Ok(()),
                        Ok(Tab::Action(payload)) => {
                            let phase = attachment.guard.status()?.phase;
                            let allowed = phase == DesktopPhase::ActiveControl
                                || (phase == DesktopPhase::ActiveView && stream::is_readonly_action(&payload));
                            if allowed && payload.len() <= stream::MAX_IPC_PAYLOAD {
                                stream::write_frame(attachment.channel, stream::TAG_ACTION, &payload).await?;
                            }
                        }
                        Ok(_) => {}
                    },
                    _ => return Ok(()),
                }
            }
            frame = stream::read_frame(attachment.channel) => {
                match frame? {
                    Some((stream::TAG_PATCH, payload)) => {
                        wire.encode(0, Display::Patch(&payload), &mut out)?;
                        socket.send(Message::Binary(std::mem::take(&mut out))).await?;
                    }
                    Some(_) => {}
                    None => return Ok(()),
                }
            }
        }
    }
}

struct Pending {
    upgrade: OnUpgrade,
    response: Response,
    browser: MountedBrowser,
    limits: Limits,
    shutdown: ConnectionShutdown,
}

fn pending(mut request: Request) -> Result<Pending, StatusCode> {
    let response_headers = handshake(&request)?;
    let extensions = request.extensions_mut();
    // `hyper::upgrade::on` alone also returns a future when no upgrade
    // exists. Require the actual server-installed extension before any 101.
    let upgrade = extensions.remove::<OnUpgrade>().ok_or(StatusCode::BAD_REQUEST)?;
    let browser = extensions.remove::<MountedBrowser>().ok_or(StatusCode::FORBIDDEN)?;
    let mut shutdown = extensions.remove::<ConnectionShutdown>().ok_or(StatusCode::FORBIDDEN)?;
    if shutdown.cancelled().now_or_never().is_some() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let limits = Limits::from_sealed(browser.limits()).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let response = (StatusCode::SWITCHING_PROTOCOLS, response_headers).into_response();
    Ok(Pending { upgrade, response, browser, limits, shutdown })
}

fn connection_upgrade(value: &HeaderValue) -> bool {
    let (mut upgrade, mut keep_alive) = (false, false);
    for token in value.as_bytes().split(|byte| *byte == b',') {
        let token = token.trim_ascii();
        if !upgrade && token.eq_ignore_ascii_case(b"upgrade") {
            upgrade = true;
        } else if !keep_alive && token.eq_ignore_ascii_case(b"keep-alive") {
            keep_alive = true;
        } else {
            return false;
        }
    }
    upgrade
}

fn handshake(request: &Request) -> Result<[(HeaderName, HeaderValue); 5], StatusCode> {
    let uri = request.uri();
    if request.method() != Method::GET || request.version() != Version::HTTP_11
        || uri.scheme().is_some() || uri.authority().is_some()
        || uri.path_and_query().map(|target| target.as_str()) != Some(PATH)
        || !request.body().is_end_stream() || request.body().size_hint().exact() != Some(0)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let pin = request.extensions().get::<WorkspaceOrigin>().ok_or(StatusCode::FORBIDDEN)?;
    let headers = request.headers();
    // A browser handshake is a closed surface. Do not pass credentials,
    // cookies, identity metadata, forwarded authority or body framing through.
    for name in headers.keys() {
        if headers.get_all(name).iter().nth(1).is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let value = &headers[name];
        let permitted = match name.as_str() {
            "host" | "origin" | "connection" | "upgrade" | "sec-websocket-key"
            | "sec-websocket-version" | "sec-websocket-protocol"
            | "accept" | "accept-encoding" | "accept-language" | "cache-control" | "pragma"
            | "user-agent" | "priority" | "dnt" | "sec-gpc" | "sec-ch-ua"
            | "sec-ch-ua-platform" | "sec-ch-ua-mobile" => true,
            "content-length" => value == "0",
            "sec-fetch-site" => value == "same-origin",
            "sec-fetch-mode" => value == "websocket",
            "sec-fetch-dest" => value == "empty",
            // Chrome offers compression unsolicited. Decline that exact
            // offer by never echoing an extension in the response.
            "sec-websocket-extensions" => value == "permessage-deflate; client_max_window_bits",
            _ => false,
        };
        if !permitted {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let required = |name| headers.get(name).ok_or(StatusCode::BAD_REQUEST);
    if !pin.matches(required(header::HOST)?, required(header::ORIGIN)?) {
        return Err(StatusCode::FORBIDDEN);
    }
    if !connection_upgrade(required(header::CONNECTION)?)
        || !required(header::UPGRADE)?.as_bytes().eq_ignore_ascii_case(b"websocket")
        || required(header::SEC_WEBSOCKET_VERSION)? != "13"
        || required(header::SEC_WEBSOCKET_PROTOCOL)? != PROTOCOL
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let key = required(header::SEC_WEBSOCKET_KEY)?.as_bytes();
    if key.len() != 24 || !matches!(STANDARD.decode_slice(key, &mut [0u8; 18]), Ok(16)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let accept = HeaderValue::from_str(&derive_accept_key(key)).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok([
        (header::CONNECTION, HeaderValue::from_static("Upgrade")),
        (header::UPGRADE, HeaderValue::from_static("websocket")),
        (header::SEC_WEBSOCKET_ACCEPT, accept),
        (header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(PROTOCOL)),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use futures::StreamExt;
    use std::convert::Infallible;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::watch;

    const ORIGIN: &str = "https://guest.example:8443";
    // RFC 6455 §1.3: encode the public 16-byte challenge as the client does.
    const RFC_NONCE: &[u8; 16] = b"the sample nonce";

    fn request() -> Request {
        axum::http::Request::get(PATH)
            .extension(WorkspaceOrigin::parse(ORIGIN).unwrap())
            .header(header::HOST, "guest.example:8443")
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, STANDARD.encode(RFC_NONCE))
            .header(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL)
            .header(header::SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate; client_max_window_bits")
            .body(Body::empty()).unwrap()
    }

    #[test]
    fn chrome_offer_is_declined_and_rfc6455_nonce_is_not_a_credential() {
        let mut req = request();
        let headers = axum::http::HeaderMap::from_iter(handshake(&req).unwrap());
        assert_eq!(headers[header::SEC_WEBSOCKET_ACCEPT], "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(headers[header::SEC_WEBSOCKET_PROTOCOL], PROTOCOL);
        assert!(!headers.contains_key(header::SEC_WEBSOCKET_EXTENSIONS));
        req.headers_mut().remove(header::SEC_WEBSOCKET_EXTENSIONS);
        req.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        assert_eq!(axum::http::HeaderMap::from_iter(handshake(&req).unwrap()), headers);
        // Header agreement cannot produce a switch without Hyper's real upgrade.
        assert!(matches!(pending(req), Err(StatusCode::BAD_REQUEST)));
    }

    #[test]
    fn refuses_ambiguous_authorities_credentials_protocols_and_hop_headers() {
        for (name, value) in [
            ("origin", "null"), ("origin", "https://foreign.example:8443"),
            ("origin", "https://guest.example"), ("origin", "https://guest.example:8443/"),
            ("host", "foreign.example:8443"), ("host", "guest.example:443"),
            ("host", "guest.example:8443@foreign.example"), ("cookie", "sid=abc"),
            ("authorization", "Bearer abc"), ("proxy-authorization", "Basic abc"),
            (op_identity::sealed_id::HTTP_HEADER_NAME, "abc"), ("x-oracle-proof-bin", "abc"),
            ("x-wireguard-pubkey", "abc"), ("x-ghostbridge-trace-id", "abc"),
            ("forwarded", "host=guest.example:8443"), ("x-forwarded-host", "guest.example:8443"),
            ("sec-fetch-site", "cross-site"), ("sec-websocket-version", "12"),
            ("sec-websocket-protocol", "3tched.desktop.v1, token"),
            ("sec-websocket-protocol", "3tched.desktop.v2"), ("sec-websocket-key", "AA=="),
            ("sec-websocket-key", "AAAAAAAAAAAAAAAAAAAAAB=="), // nonzero padding bits
            ("sec-websocket-extensions", "permessage-deflate; client_max_window_bits=8"),
            ("sec-websocket-extensions", "permessage-deflate; client_max_window_bits, other"),
            ("sec-websocket-extensions", "other"), ("connection", "notupgrade"),
            ("connection", "close, Upgrade"), ("connection", "Upgrade, origin"),
            ("connection", "Upgrade, Upgrade"), ("connection", "keep-alive"),
            ("upgrade", "websocket, h2c"), ("content-length", "1"),
            ("transfer-encoding", "chunked"), ("expect", "100-continue"),
        ] {
            let mut req = request();
            req.headers_mut().insert(name, HeaderValue::from_static(value));
            assert!(handshake(&req).is_err(), "{name}");
        }
        for name in ["host", "origin", "connection", "upgrade", "sec-websocket-key",
            "sec-websocket-version", "sec-websocket-protocol", "sec-websocket-extensions"] {
            let mut req = request();
            let value = req.headers_mut().remove(name).unwrap();
            if name != "sec-websocket-extensions" {
                assert!(handshake(&req).is_err(), "missing {name}");
            }
            req.headers_mut().append(name, value.clone());
            req.headers_mut().append(name, value);
            assert!(handshake(&req).is_err(), "duplicate {name}");
        }
    }

    #[test]
    fn refuses_missing_pin_non_origin_form_body_and_non_http11_get() {
        let mut req = request();
        req.extensions_mut().remove::<WorkspaceOrigin>();
        assert!(handshake(&req).is_err());
        for uri in ["/desktop", "/api/desktop/", "/api/desktop?", "/api/desktop?token=1",
            "https://guest.example:8443/api/desktop", "https://foreign.example/api/desktop"] {
            let mut req = request();
            *req.uri_mut() = uri.parse().unwrap();
            assert!(handshake(&req).is_err(), "{uri}");
        }
        let mut req = request();
        *req.method_mut() = Method::HEAD;
        assert!(handshake(&req).is_err());
        *req.method_mut() = Method::GET;
        *req.version_mut() = Version::HTTP_2;
        assert!(handshake(&req).is_err());
        *req.version_mut() = Version::HTTP_11;
        *req.body_mut() = Body::from("unexpected");
        assert!(handshake(&req).is_err());
    }

    #[tokio::test]
    async fn native_hyper_upgrade_without_the_mounted_tls_description_is_forbidden() {
        // Exercise the real Hyper upgrade extension, without manufacturing an
        // authority or registering a dummy viewer to accept the stream.
        let (mut client, server) = tokio::io::duplex(1024);
        let service = hyper::service::service_fn(|request: hyper::Request<hyper::body::Incoming>| async {
            let mut req = request.map(Body::new);
            req.extensions_mut().insert(WorkspaceOrigin::parse(ORIGIN).unwrap());
            assert!(req.extensions().get::<OnUpgrade>().is_some());
            let Err(status) = pending(req) else { panic!("unmounted upgrade") };
            assert_eq!(status, StatusCode::FORBIDDEN);
            Ok::<_, Infallible>(status.into_response())
        });
        let connection = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), service).with_upgrades();
        let browser = async {
            let nonce = STANDARD.encode(RFC_NONCE);
            let request = format!("GET /api/desktop HTTP/1.1\r\nHost: guest.example:8443\r\nOrigin: {ORIGIN}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {nonce}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut status = [0; 12];
            client.read_exact(&mut status).await.unwrap();
            assert_eq!(&status, b"HTTP/1.1 403");
            drop(client);
        };
        let (result, ()) = tokio::join!(connection, browser);
        result.unwrap();
    }

    #[tokio::test]
    async fn door_shutdown_interrupts_an_idle_binary_stream_and_drops_the_transport() {
        let (stop, stopped) = watch::channel(false);
        let (mut peer, stream) = tokio::io::duplex(128);
        let limits = Limits::from_sealed((4096, 65536)).unwrap();
        let mut socket = WebSocketStream::from_raw_socket(stream, Role::Server, Some(limits.websocket())).await;
        let idle = until_shutdown(ConnectionShutdown::new(stopped), async move {
            let _ = socket.next().await;
        });
        tokio::pin!(idle);
        assert!(futures::poll!(&mut idle).is_pending());
        stop.send_replace(true);
        tokio::time::timeout(Duration::from_secs(1), idle).await.unwrap();
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }
}
