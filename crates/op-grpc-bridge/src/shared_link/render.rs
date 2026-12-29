//! Read a preview's app frame in a disposable, offline browser. The browser
//! owns redirects and script execution. Only the turn's broker can do I/O.

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures::{StreamExt, stream::FuturesUnordered};
use hyper::{Request, Response};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::pipe::{Receiver, Sender};

use super::{BackendContext, PreviewBroker, PreviewResource, SharedLinkOutput, Status, Url, failed};

const MAX_FRAME: usize = 256 * 1024;
const MAX_EVENTS: usize = 4096;
const MAX_INPUT: usize = 12 * 1024 * 1024;
const MAX_ACTIVE: usize = 16;

// Run in a new isolated world, never the application's JS context. Wait for
// the initial modules and one quiet DOM interval, even for below-fold text.
// Do not return markup, form values, URLs, credentials or other frame state.
const VISIBLE_TEXT: &str = r#"new Promise(resolve => {
    if (window === window.top || location.protocol !== 'https:' || !location.hostname.endsWith('.lovable.app')) {
        resolve(null);
        return;
    }
    function start() {
        let settle;
        const observer = new MutationObserver(changed);
        const deadline = setTimeout(() => finish(true), 4000);
        function changed() {
            clearTimeout(settle);
            settle = setTimeout(() => finish(false), 700);
        }
        function finish(final) {
            const body = document.body;
            const raw = body && body.checkVisibility() ? body.innerText.trim() : '';
            const pending = /^(?:loading(?: app)?|please wait|just a moment)?[.\s…]*$/i.test(raw);
            if (pending && !final) return;
            observer.disconnect();
            clearTimeout(settle);
            clearTimeout(deadline);
            if (document.querySelector('input[type=password]')?.checkVisibility()) {
                resolve({login:true});
                return;
            }
            const truncated = raw.length > 24576;
            let sample = truncated ? raw.slice(0, 24576) : raw;
            // Do not turn a clipped URL or opaque value into a short word.
            if (truncated) sample = sample.replace(/\S+$/, '');
            const text = pending ? '' : sample.toWellFormed()
                .replace(/https?:\/\/\S+|[A-Za-z0-9_=-]{48,}/gi, '');
            resolve({text, truncated});
        }
        observer.observe(document, {subtree:true, childList:true, characterData:true});
        changed();
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, {once:true});
    else start();
})"#;

struct Pipe {
    tx: Sender,
    rx: BufReader<Receiver>,
    serial: u64,
    frame: Vec<u8>,
    events: usize,
    bytes: usize,
}

impl Pipe {
    async fn send(&mut self, session: &str, method: &str, params: Value) -> Result<u64, Status> {
        self.serial += 1;
        let mut command = json!({"id": self.serial, "method": method});
        if !session.is_empty() {
            command["sessionId"] = json!(session);
        }
        command["params"] = params;
        let mut bytes = serde_json::to_vec(&command).map_err(|_| Status::Unavailable)?;
        drop(command);
        bytes.push(0);
        self.tx.write_all(&bytes).await.map_err(|_| Status::Unavailable)?;
        Ok(self.serial)
    }

    // read_until retains a partial NUL frame across select! cancellation.
    async fn next(&mut self) -> Result<Value, Status> {
        let room = MAX_FRAME - self.frame.len();
        (&mut self.rx).take(room as u64).read_until(0, &mut self.frame).await
            .map_err(|_| Status::Unavailable)?;
        self.events += 1;
        self.bytes += self.frame.len();
        if self.events > MAX_EVENTS || self.bytes > MAX_INPUT || self.frame.pop() != Some(0) {
            return Err(Status::Unavailable);
        }
        let event = serde_json::from_slice(&self.frame).map_err(|_| Status::Unavailable)?;
        self.frame.clear();
        Ok(event)
    }

    // Sequential initialization only, before navigation. Never wait for a
    // navigation reply synchronously: it depends on servicing Fetch events.
    async fn setup(&mut self, session: &str, method: &str, params: Value) -> Result<Value, Status> {
        let id = self.send(session, method, params).await?;
        loop {
            let mut event = self.next().await?;
            if event["id"] == id {
                return event.get_mut("result").map(Value::take).ok_or(Status::Unavailable);
            }
            if event["method"] == "Fetch.requestPaused" {
                self.deny(event["sessionId"].as_str().unwrap_or_default(), &event["params"]["requestId"]).await?;
            }
        }
    }

    async fn deny(&mut self, session: &str, id: &Value) -> Result<(), Status> {
        self.send(session, "Fetch.failRequest", json!({"requestId": id, "errorReason": "BlockedByClient"})).await?;
        Ok(())
    }

    async fn fulfill(&mut self, session: &str, id: &Value, response: Response<Vec<u8>>) -> Result<(), Status> {
        // Binary headers keep repeated Set-Cookie fields and the entire
        // Location (including a transient redirect fragment) intact.
        let mut headers = Vec::new();
        for (name, value) in response.headers() {
            headers.extend_from_slice(name.as_str().as_bytes());
            headers.extend_from_slice(b": ");
            headers.extend_from_slice(value.as_bytes());
            headers.push(0);
        }
        let mut params = json!({
            "requestId": id, "responseCode": response.status().as_u16(),
            "binaryResponseHeaders": STANDARD.encode(headers),
        });
        params["body"] = Value::String(STANDARD.encode(response.into_body()));
        self.send(session, "Fetch.fulfillRequest", params).await?;
        Ok(())
    }
}

struct Frames {
    root: String,
    app: Option<String>,
}

impl Frames {
    fn request(&mut self, paused: &Value) -> Option<(Request<()>, PreviewResource)> {
        let data = &paused["request"];
        let method = data["method"].as_str()?;
        let frame = paused["frameId"].as_str()?;
        if frame.is_empty() || data["hasPostData"] == true || !matches!(method, "GET" | "OPTIONS") {
            return None;
        }
        // CDP provides urlFragment separately. Only the browser sees it.
        let mut request = Request::builder().method(method).uri(data["url"].as_str()?).body(()).ok()?;
        let host = request.uri().host()?;
        let shell = frame == self.root;
        let app = host.ends_with(".lovable.app");
        if request.uri().scheme_str() != Some("https")
            || !(shell && matches!(host, "lovable.dev" | "api.lovable.dev") || !shell && app)
        {
            return None;
        }
        let kind = match (method, paused["resourceType"].as_str()?) {
            ("OPTIONS", _) if host == "api.lovable.dev" => PreviewResource::Preflight,
            ("GET", "Document") if shell && host == "lovable.dev" => PreviewResource::MainDocument,
            ("GET", "Document") if app => {
                self.app.get_or_insert_with(|| frame.to_owned());
                PreviewResource::Frame
            }
            ("GET", "Script") => PreviewResource::Script,
            ("GET", "Stylesheet") => PreviewResource::Style,
            ("GET", "XHR" | "Fetch") => PreviewResource::Fetch,
            _ => return None,
        };
        if !shell && self.app.as_deref() != Some(frame) {
            return None;
        }
        for (name, value) in data["headers"].as_object()? {
            request.headers_mut().append(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).ok()?,
                value.as_str()?.parse().ok()?,
            );
        }
        Some((request, kind))
    }
}

struct Delivery {
    session: String,
    id: Value,
    document: bool,
    api: bool,
    response: Result<Response<Vec<u8>>, Status>,
}

// These are the only asynchronous replies needed after setup. Commands on
// flattened child sessions use the same monotonically increasing IDs.
enum After {
    Resume,
    World(String),
    Text(String),
}

pub(super) async fn read(ctx: &BackendContext<'_>, shared: &Url) -> SharedLinkOutput {
    run(ctx, shared).await.unwrap_or_else(failed)
}

async fn run(ctx: &BackendContext<'_>, shared: &Url) -> Result<SharedLinkOutput, Status> {
    let broker = PreviewBroker::new(ctx, shared)?;
    // Dropping the lease terminates the entire disposable browser namespace.
    let (tx, rx, _lease) = super::launcher::open().map_err(|_| Status::Unavailable)?;
    let mut pipe = Pipe {
        tx, rx: BufReader::new(rx), serial: 0, frame: Vec::new(), events: 0, bytes: 0,
    };
    // Browser-level interception covers the first cross-site navigation,
    // before Chromium has created a child target for its new process.
    pipe.setup("", "Fetch.enable", json!({})).await?;
    let target = pipe.setup("", "Target.createTarget", json!({"url":"about:blank"})).await?;
    let attached = pipe.setup("", "Target.attachToTarget", json!({
        "targetId": target["targetId"], "flatten": true,
    })).await?;
    let root = attached["sessionId"].as_str().ok_or(Status::Unavailable)?;
    pipe.setup(root, "Fetch.enable", json!({})).await?;
    pipe.setup(root, "Page.enable", json!({})).await?;
    pipe.setup(root, "Emulation.setDeviceMetricsOverride", json!({
        "width": 1440, "height": 960, "deviceScaleFactor": 1, "mobile": false,
    })).await?;
    pipe.setup(root, "Target.setAutoAttach", json!({
        "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true,
        "filter": [{"type":"iframe"}, {"exclude":true}],
    })).await?;
    let tree = pipe.setup(root, "Page.getFrameTree", json!({})).await?;
    let mut frames = Frames {
        root: tree["frameTree"]["frame"]["id"].as_str().ok_or(Status::Unavailable)?.to_owned(),
        app: None,
    };
    pipe.send(root, "Page.navigate", json!({"url":shared.as_str()})).await?;
    let mut after = HashMap::new();
    let mut jobs = FuturesUnordered::new();
    let mut failure = None;
    let mut active_world = None;
    let mut targets = 0;
    loop {
        if !ctx.caller.shared_link_is_current() {
            return Err(Status::Blocked);
        }
        // Each job borrows the broker. Dropping this loop cancels all I/O;
        // stop accepting more pauses when the in-flight window is full.
        let mut event = tokio::select! {
            Some(Delivery {session, id, document, api, response}) = jobs.next() => {
                match response {
                    Ok(response) => pipe.fulfill(&session, &id, response).await?,
                    Err(status) => {
                        pipe.deny(&session, &id).await?;
                        if document || (api && status == Status::AccessRequired && frames.app.is_none()) {
                            return Err(status);
                        }
                        if api { failure = Some(status); }
                    }
                }
                continue;
            }
            result = pipe.next(), if jobs.len() < MAX_ACTIVE => result?,
        };
        let session = event["sessionId"].as_str().unwrap_or_default();
        let params = &event["params"];
        match event["method"].as_str() {
            Some("Fetch.requestPaused") => {
                let Some((request, kind)) = frames.request(params) else {
                    pipe.deny(session, &params["requestId"]).await?;
                    continue;
                };
                let session = session.to_owned();
                let id = event["params"]["requestId"].take();
                let document = matches!(kind, PreviewResource::MainDocument | PreviewResource::Frame);
                let api = request.uri().host() == Some("api.lovable.dev");
                let broker = &broker;
                jobs.push(async move {
                    let response = broker.request(request, kind).await;
                    Delivery { session, id, document, api, response }
                });
            }
            Some("Target.attachedToTarget") if params["targetInfo"]["type"] == "iframe" => {
                targets += 1;
                if targets > 8 { return Err(Status::Blocked); }
                let child = params["sessionId"].as_str().ok_or(Status::Unavailable)?;
                pipe.send(child, "Page.enable", json!({})).await?;
                let id = pipe.send(child, "Fetch.enable", json!({})).await?;
                after.insert(id, After::Resume);
            }
            Some("Page.frameNavigated") | None => {
                let result = &event["result"];
                if let Some(step) = event["id"].as_u64().and_then(|id| after.remove(&id)) {
                    match step {
                        After::Resume => {
                            // A refused subframe can detach before replying.
                            // The browser-level interceptor is already active.
                            if !result.is_object() { continue; }
                            pipe.send(session, "Runtime.runIfWaitingForDebugger", json!({})).await?;
                            // Also cover an OOPIF already committed on attachment.
                            pipe.send(session, "Page.getFrameTree", json!({})).await?;
                        }
                        After::World(url) => {
                            let Some(context) = result["executionContextId"].as_u64() else {
                                active_world = None;
                                continue;
                            };
                            let id = pipe.send(session, "Runtime.evaluate", json!({
                                "contextId": context, "expression": VISIBLE_TEXT,
                                "returnByValue": true, "awaitPromise": true, "silent": true,
                            })).await?;
                            after.insert(id, After::Text(url));
                        }
                        After::Text(url) => {
                            let value = &result["result"]["value"];
                            if value["login"] == true { return Err(Status::AccessRequired); }
                            let Some(text) = value["text"].as_str() else {
                                active_world = None;
                                continue;
                            };
                            let output = broker.finish(&url, text, value["truncated"] == true);
                            if output.status == Status::Empty && let Some(status) = failure {
                                return Err(status);
                            }
                            return Ok(output);
                        }
                    }
                    continue;
                }
                let frame = params.get("frame").unwrap_or(&result["frameTree"]["frame"]);
                let Some(frame_id) = frame["id"].as_str() else { continue };
                if frames.app.as_deref() != Some(frame_id)
                    || frame["unreachableUrl"].as_str().is_some_and(|url| !url.is_empty())
                    || active_world.as_deref() == Some(session)
                {
                    continue;
                }
                let Some(url) = frame["url"].as_str().and_then(|raw| Url::parse(raw).ok()) else { continue };
                if url.scheme() != "https" || !url.domain().is_some_and(|host| host.ends_with(".lovable.app")) {
                    continue;
                }
                // The frame event and the post-attach tree may both report
                // this document. Keep only the origin for the broker check.
                active_world = Some(session.to_owned());
                let id = pipe.send(session, "Page.createIsolatedWorld", json!({"frameId":frame_id})).await?;
                after.insert(id, After::World(url.origin().ascii_serialization()));
            }
            _ => {}
        }
    }
}
