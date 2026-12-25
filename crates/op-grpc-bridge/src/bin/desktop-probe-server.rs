//! Temporary standalone Axum server for the output-only desktop probe.
//! Serves the harness UI build and streams probe SSE frames on POST /api/chat.

use std::{net::SocketAddr, path::PathBuf, process::Stdio, sync::Arc};

use axum::{
    body::Body,
    extract::{Json, State},
    http::{header, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use tokio::{io::AsyncReadExt, process::Command};
use tower_http::services::{ServeDir, ServeFile};

#[derive(Clone)]
struct Config {
    probe_bin: PathBuf,
    ui_dir: PathBuf,
    display: String,
    xauthority: String,
    listen: SocketAddr,
}

async fn chat(State(cfg): State<Arc<Config>>, Json(body): Json<serde_json::Value>) -> Response {
    let opens_desktop = body.get("desktop").and_then(serde_json::Value::as_bool) == Some(true)
        && body
            .get("messages")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|messages| !messages.is_empty());
    if !opens_desktop {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap();
    }
    let mut cmd = Command::new(&cfg.probe_bin);
    cmd.arg("desktop-probe")
        .arg(&cfg.display)
        .arg("0")
        .env("DISPLAY", &cfg.display)
        .env("XAUTHORITY", &cfg.xauthority)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            return Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from(format!("probe spawn failed: {error}")))
                .unwrap();
        }
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.start_kill();
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::from("probe stdout unavailable"))
            .unwrap();
    };
    let stream = futures::stream::unfold((child, stdout), |(child, mut stdout)| async move {
        let mut buf = vec![0u8; 8192];
        match stdout.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Vec<u8>, std::io::Error>(buf), (child, stdout)))
            }
            Err(error) => Some((Err(error), (child, stdout))),
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONNECTION, "keep-alive")
        .body(Body::from_stream(stream))
        .unwrap()
}

#[tokio::main]
async fn main() {
    let mut cfg = Config {
        probe_bin: PathBuf::from("/usr/local/libexec/op-dbus/bin/op-grpc-bridge"),
        ui_dir: PathBuf::from("probe-ui"),
        display: ":0".into(),
        xauthority: String::new(),
        listen: "127.0.0.1:8080".parse().unwrap(),
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--probe" => cfg.probe_bin = args.next().expect("--probe path").into(),
            "--ui" => cfg.ui_dir = args.next().expect("--ui path").into(),
            "--display" => cfg.display = args.next().expect("--display"),
            "--xauthority" => cfg.xauthority = args.next().expect("--xauthority"),
            "--listen" => cfg.listen = args.next().expect("--listen").parse().unwrap(),
            other => panic!("unknown argument {other}"),
        }
    }
    let listen = cfg.listen;
    let ui = cfg.ui_dir.clone();
    let serve = ServeDir::new(&ui).fallback(ServeFile::new(ui.join("index.html")));
    let app = Router::new()
        .route("/api/chat", post(chat))
        .fallback_service(serve)
        .with_state(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind(listen).await.unwrap();
    eprintln!("desktop-probe-server listening on http://{listen}");
    axum::serve(listener, app).await.unwrap();
}
