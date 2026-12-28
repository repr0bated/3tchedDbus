//! The relay itself: who is here, and one bounded queue per agent.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use prost_types::{ListValue, Struct, Value as Proto, value::Kind};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::{Request, Response, Status};

use crate::memory::{self, Said};
use crate::proto::{self, plugin_service_server as server};

pub const PLUGIN: &str = "agent_relay";
const MAX_TEXT: usize = 8 * 1024;
const MAX_DOING: usize = 200;
const MAX_QUEUE: usize = 100;
const MAX_AGENTS: usize = 256;
const MAX_BUILDS: usize = 64;
/// How many of the user's messages a new agent is given, and one waits for.
const MAX_SAID: usize = 25;
const MAX_SAID_TEXT: usize = 400;
const MAX_WARNINGS: usize = 500;
/// An agent silent this long is no longer listed or sent broadcasts.
const PRESENT: Duration = Duration::from_secs(2 * 60 * 60);

struct Agent {
    kind: String,
    cwd: String,
    doing: String,
    /// Takes compiler warnings in idle time.
    lints: bool,
    /// It has been told its id and who else is here.
    introduced: bool,
    seen: Instant,
    queue: VecDeque<Value>,
    /// What the user typed to others since this agent last reported in. It
    /// waits here for the next hook and never wakes the agent.
    heard: VecDeque<Said>,
    /// Set while the agent holds a live stream.
    live: Option<mpsc::Sender<Result<proto::Signal, Status>>>,
}

/// One Snowball entry: the agent it belongs to and what was sent or received.
struct Record {
    agent: String,
    tool: &'static str,
    input: String,
    outcome: String,
}

/// One place in the build line.
struct Build {
    ticket: u64,
    id: String,
    what: String,
    /// The commit being released, when this is a release.
    release: Option<String>,
    /// Lint runs wait for idle time and stop when a real build arrives.
    lint: bool,
    active: bool,
    tx: mpsc::Sender<Result<proto::Signal, Status>>,
}

struct Builds {
    next_ticket: u64,
    line: VecDeque<Build>,
    /// Commit and agent of the last release that finished well.
    released: Option<(String, String)>,
    /// When a real build last used the compiler.
    busy: Instant,
    /// How long the compiler must be quiet before linting.
    quiet: Duration,
    /// Compiler warnings waiting for idle time, and the lint step's state.
    warnings: BTreeSet<String>,
    step_state: Vec<u8>,
}

impl Default for Builds {
    fn default() -> Self {
        Self {
            next_ticket: 0,
            line: VecDeque::new(),
            released: None,
            busy: Instant::now(),
            quiet: Duration::from_secs(600),
            warnings: BTreeSet::new(),
            step_state: crate::step::fresh_state(),
        }
    }
}

impl Builds {
    fn idle(&self) -> bool {
        self.busy.elapsed() >= self.quiet && !self.line.iter().any(|build| !build.lint)
    }

    /// Give the compiler to the first real build, or to linting when idle.
    /// A running lint run is told to stop as soon as a real build waits.
    fn advance(&mut self) {
        let waiting = self
            .line
            .iter()
            .position(|build| !build.lint && !build.active);
        if let Some(holder) = self.line.iter().find(|build| build.active) {
            if holder.lint && waiting.is_some() {
                let _ = holder
                    .tx
                    .try_send(Ok(signal(&holder.id, &json!({"stop": true}))));
            }
            return;
        }
        let idle = self.idle();
        let next = waiting.or_else(|| self.line.iter().position(|_| idle));
        let (commit, by) = self.released.clone().unwrap_or_default();
        if let Some(build) = next.and_then(|at| self.line.get_mut(at)) {
            build.active = true;
            let turn = json!({"turn": true, "released": commit, "released_by": by});
            let _ = build.tx.try_send(Ok(signal(&build.id, &turn)));
        }
    }
}

#[derive(Clone, Default)]
pub struct Relay {
    builds: Arc<Mutex<Builds>>,
    agents: Arc<Mutex<BTreeMap<String, Agent>>>,
    snowball: Option<mpsc::UnboundedSender<Record>>,
    /// What the user typed lately, in any session. Held in memory only.
    said: Arc<Mutex<VecDeque<Said>>>,
}

fn field<'a>(args: &'a Value, name: &str, limit: usize) -> Result<&'a str, Status> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty() && text.len() <= limit)
        .ok_or_else(|| Status::invalid_argument(format!("{name} must be 1..={limit} bytes")))
}

fn cut(text: &str, limit: usize) -> String {
    text.char_indices()
        .take_while(|(at, c)| at + c.len_utf8() <= limit)
        .map(|(_, c)| if c.is_control() { ' ' } else { c })
        .collect()
}

/// How long ago, in the largest whole unit.
pub fn ago(at_ms: i64) -> String {
    let minutes = (memory::now_ms() - at_ms).max(0) / 60_000;
    match minutes {
        0..60 => format!("{minutes}m"),
        60..2880 => format!("{}h", minutes / 60),
        _ => format!("{}d", minutes / 1440),
    }
}

fn shown(said: &Said) -> Value {
    json!({"ago": ago(said.at_ms), "to": said.who, "text": said.text})
}

fn signal(id: &str, message: &Value) -> proto::Signal {
    proto::Signal {
        plugin_id: PLUGIN.into(),
        object_path: id.into(),
        signal_name: "message".into(),
        arguments: vec![to_proto(message)],
        ..Default::default()
    }
}

impl Agent {
    fn deliver(&mut self, id: &str, message: Value) {
        if let Some(live) = &self.live {
            if live.try_send(Ok(signal(id, &message))).is_ok() {
                return;
            }
            self.live = None;
        }
        if self.queue.len() == MAX_QUEUE {
            self.queue.pop_front();
        }
        self.queue.push_back(message);
    }
}

impl Relay {
    fn agents(&self) -> Result<MutexGuard<'_, BTreeMap<String, Agent>>, Status> {
        self.agents
            .lock()
            .map_err(|_| Status::internal("relay state is poisoned"))
    }

    fn list(agents: &BTreeMap<String, Agent>, except: &str) -> Vec<Value> {
        agents
            .iter()
            .filter(|(id, agent)| id.as_str() != except && agent.seen.elapsed() < PRESENT)
            .map(|(id, agent)| {
                json!({"id": id, "kind": agent.kind, "cwd": agent.cwd, "doing": agent.doing, "lints": agent.lints,
                       "seen_seconds_ago": agent.seen.elapsed().as_secs()})
            })
            .collect()
    }

    /// An agent reports in: record it, tell the others if it is new, and hand
    /// over what is waiting for it.
    fn hello(&self, args: &Value) -> Result<Value, Status> {
        let id = field(args, "id", 128)?;
        let kind = field(args, "kind", 32)?;
        let text = |name: &str| args.get(name).and_then(Value::as_str).unwrap_or_default();
        let mut agents = self.agents()?;
        agents.retain(|_, agent| agent.live.is_some() || agent.seen.elapsed() < PRESENT);
        let new = !agents.contains_key(id);
        if new {
            if agents.len() >= MAX_AGENTS {
                return Err(Status::resource_exhausted("too many agents"));
            }
            let joined = json!({"from": "relay", "to": "all",
                "text": format!("{id} joined, working in {}", cut(text("cwd"), 256))});
            for (other, agent) in agents.iter_mut() {
                agent.deliver(other, joined.clone());
            }
            agents.insert(
                id.into(),
                Agent {
                    kind: kind.into(),
                    cwd: String::new(),
                    doing: String::new(),
                    lints: false,
                    introduced: false,
                    seen: Instant::now(),
                    queue: VecDeque::new(),
                    heard: VecDeque::new(),
                    live: None,
                },
            );
        }
        let agent = agents
            .get_mut(id)
            .ok_or_else(|| Status::internal("agent vanished"))?;
        agent.seen = Instant::now();
        if !text("cwd").is_empty() {
            agent.cwd = cut(text("cwd"), 256);
        }
        if !text("doing").is_empty() {
            agent.doing = cut(text("doing"), MAX_DOING);
        }
        // Some hooks cannot hand text to their agent: nothing is given out then.
        if args["peek"] == true {
            return Ok(json!({}));
        }
        let new = !std::mem::replace(&mut agent.introduced, true);
        let messages: Vec<Value> = agent.queue.drain(..).collect();
        let mut heard: Vec<Said> = agent.heard.drain(..).collect();
        if new {
            heard = self
                .said()?
                .iter()
                .filter(|said| said.who != id)
                .cloned()
                .collect();
        }
        let said: Vec<Value> = heard.iter().map(shown).collect();
        let others = Self::list(&agents, id);
        drop(agents);
        Ok(
            json!({"new": new, "messages": messages, "others": others, "builds": self.line()?, "said": said}),
        )
    }

    fn said(&self) -> Result<MutexGuard<'_, VecDeque<Said>>, Status> {
        self.said
            .lock()
            .map_err(|_| Status::internal("shared memory is poisoned"))
    }

    /// Keep what the user just typed, and hold it for every other agent.
    /// Messages of one or two words say nothing outside their own session.
    fn hear(&self, new: Vec<Said>, first: bool) -> Result<(), Status> {
        let mut agents = self.agents()?;
        let mut recent = self.said()?;
        for mut said in new {
            if said.text.split_whitespace().nth(2).is_none() {
                continue;
            }
            said.text = cut(&memory::redact(&said.text), MAX_SAID_TEXT);
            for (_, agent) in agents
                .iter_mut()
                .filter(|(id, agent)| !first && agent.introduced && **id != said.who)
            {
                if agent.heard.len() == MAX_SAID {
                    agent.heard.pop_front();
                }
                agent.heard.push_back(said.clone());
            }
            if recent.len() == MAX_SAID {
                recent.pop_front();
            }
            recent.push_back(said);
        }
        Ok(())
    }

    async fn follow_sessions(self, home: PathBuf) {
        let mut watch = memory::Watch::new(home);
        let mut first = true;
        loop {
            let read = tokio::task::spawn_blocking(move || {
                let said = watch.poll();
                (watch, said)
            });
            let Ok((back, said)) = read.await else {
                eprintln!("session memory stopped: reading the sessions failed");
                return;
            };
            watch = back;
            if let Err(error) = self.hear(said, std::mem::take(&mut first)) {
                eprintln!("session memory: {error}");
            }
            tokio::time::sleep(memory::POLL).await;
        }
    }

    /// Tell every agent but `except`.
    fn announce(&self, except: &str, text: &str) -> Result<(), Status> {
        let notice = json!({"from": "relay", "to": "all", "text": text});
        for (id, agent) in self.agents()?.iter_mut() {
            if id != except {
                agent.deliver(id, notice.clone());
            }
        }
        Ok(())
    }

    fn builds(&self) -> Result<MutexGuard<'_, Builds>, Status> {
        self.builds
            .lock()
            .map_err(|_| Status::internal("build line is poisoned"))
    }

    fn line(&self) -> Result<Vec<Value>, Status> {
        let builds = self.builds()?;
        Ok(builds
            .line
            .iter()
            .map(|build| json!({"id": build.id, "what": build.what, "active": build.active}))
            .collect())
    }

    /// Join the build line. The place lasts as long as the caller's stream, so
    /// an agent that dies gives its turn to the next one.
    fn join_builds(
        &self,
        id: &str,
        what: String,
        release: Option<String>,
        lint: bool,
    ) -> Result<mpsc::Receiver<Result<proto::Signal, Status>>, Status> {
        let (tx, rx) = mpsc::channel(MAX_BUILDS * 4);
        let mut builds = self.builds()?;
        if builds.line.len() >= MAX_BUILDS {
            return Err(Status::resource_exhausted("the build line is full"));
        }
        let ticket = builds.next_ticket;
        builds.next_ticket += 1;
        let ahead = builds.line.iter().filter(|build| !build.lint).count();
        builds.line.push_back(Build {
            ticket,
            id: id.into(),
            what: what.clone(),
            release,
            lint,
            active: false,
            tx: tx.clone(),
        });
        builds.advance();
        let started = builds.line.back().is_some_and(|build| build.active);
        if !started {
            let holder = builds.line.iter().find(|build| build.active);
            let wait = json!({"turn": false, "ahead": ahead,
                "holder": holder.map(|build| &build.id), "what": holder.map(|build| &build.what)});
            let _ = tx.try_send(Ok(signal(id, &wait)));
        }
        drop(builds);
        // Lint runs are background work; only real builds are announced.
        if !lint {
            let place = if started {
                "has the build turn"
            } else {
                "waits to build"
            };
            self.announce(id, &format!("{id} {place}: {what}"))?;
        }
        let relay = self.clone();
        tokio::spawn(async move {
            tx.closed().await;
            if let Ok(mut builds) = relay.builds() {
                builds.line.retain(|build| build.ticket != ticket);
                if !lint {
                    builds.busy = Instant::now();
                }
                builds.advance();
            }
        });
        Ok(rx)
    }

    /// The front of the line reports how its build ended.
    fn built(&self, args: &Value) -> Result<Value, Status> {
        let id = field(args, "id", 128)?;
        let ok = args.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let mut builds = self.builds()?;
        let (what, release, lint) = builds
            .line
            .iter()
            .find(|build| build.active && build.id == id)
            .map(|build| (build.what.clone(), build.release.clone(), build.lint))
            .ok_or_else(|| Status::failed_precondition("this agent has no build turn"))?;
        if let (true, Some(commit)) = (ok, release) {
            builds.released = Some((commit, id.into()));
        }
        if !lint {
            let found = args["warnings"].as_array().into_iter().flatten();
            for warning in found.filter_map(Value::as_str) {
                if builds.warnings.len() < MAX_WARNINGS {
                    builds.warnings.insert(cut(warning, 400));
                }
            }
        }
        drop(builds);
        if lint {
            return Ok(json!({}));
        }
        let end = if ok { "finished" } else { "FAILED" };
        self.announce(id, &format!("{id} {end}: {what}"))?;
        self.record(id, "coordinated_build", &what, end.into());
        Ok(json!({}))
    }

    fn send(&self, args: &Value) -> Result<Value, Status> {
        let (from, to) = (field(args, "from", 128)?, field(args, "to", 128)?);
        let message = json!({"from": from, "to": to, "text": field(args, "text", MAX_TEXT)?});
        let mut agents = self.agents()?;
        let mut reached = Vec::new();
        for (id, agent) in agents.iter_mut() {
            let present = agent.live.is_some() || agent.seen.elapsed() < PRESENT;
            if id != from && (id == to || (present && (to == "all" || agent.kind == to))) {
                agent.deliver(id, message.clone());
                reached.push(id.clone());
            }
        }
        if reached.is_empty() {
            return Err(Status::not_found(format!("no agent here matches {to}")));
        }
        drop(agents);
        let text = field(args, "text", MAX_TEXT)?;
        self.record(
            from,
            "agent_message.sent",
            text,
            format!("delivered to {}", reached.join(", ")),
        );
        for id in &reached {
            self.record(id, "agent_message.received", text, format!("from {from}"));
        }
        Ok(json!({ "sent_to": reached }))
    }

    /// The agent takes, or gives up, the lint role.
    fn lint_role(&self, args: &Value) -> Result<Value, Status> {
        let mut agents = self.agents()?;
        let agent = agents
            .get_mut(field(args, "id", 128)?)
            .ok_or_else(|| Status::not_found("this agent has not reported in"))?;
        agent.lints = args["off"] != true;
        agent.seen = Instant::now();
        Ok(json!({ "lints": agent.lints }))
    }

    /// In idle time, let Zerolang hand waiting warnings to a lint worker.
    /// Without a worker they stay here.
    async fn hand_out_warnings(&self, dir: &Path) -> Result<(), Status> {
        let (warnings, state) = {
            let builds = self.builds()?;
            if builds.warnings.is_empty() || !builds.idle() {
                return Ok(());
            }
            (builds.warnings.clone(), builds.step_state.clone())
        };
        let workers: Vec<String> = {
            let agents = self.agents()?;
            let mut workers: Vec<_> = agents
                .iter()
                .filter(|(_, agent)| {
                    agent.lints && (agent.live.is_some() || agent.seen.elapsed() < PRESENT)
                })
                .map(|(id, agent)| (agent.queue.len(), id.clone()))
                .collect();
            workers.sort();
            workers.into_iter().map(|(_, id)| id).collect()
        };
        if workers.is_empty() {
            return Ok(());
        }
        let worker = match crate::step::choose(dir, &state, workers.len()).await {
            Ok((chosen, next)) => {
                self.builds()?.step_state = next;
                chosen.and_then(|at| workers.get(at))
            }
            Err(error) => {
                eprintln!("Zerolang step failed, using the first lint worker: {error:#}");
                workers.first()
            }
        };
        let Some(worker) = worker else {
            return Ok(());
        };
        // As many as fit one message; the rest go out next time.
        let mut sent = Vec::new();
        let mut text = format!(
            "{} compiler warnings to clean up in idle time. Check each still exists, leave files \
             another agent is changing, and run any cargo command as: op-agent-relay build --lint \
             --from {worker} -- <command>. It waits for idle time and stops (exit 75) when a real \
             build arrives; run it again later.",
            warnings.len()
        );
        for warning in warnings {
            if text.len() + warning.len() + 3 > MAX_TEXT {
                break;
            }
            text.push_str("\n- ");
            text.push_str(&warning);
            sent.push(warning);
        }
        let message = json!({"from": "zerolang", "to": worker, "text": text});
        match self.agents()?.get_mut(worker) {
            Some(agent) => agent.deliver(worker, message),
            None => return Ok(()),
        }
        let mut builds = self.builds()?;
        for warning in &sent {
            builds.warnings.remove(warning);
        }
        drop(builds);
        let outcome = format!("{} warnings handed over", sent.len());
        self.record(worker, "lint_handoff", "idle-time lint work", outcome);
        Ok(())
    }

    /// Watch for idle time. A compiler used outside the line counts as busy.
    async fn watch_idle(self, dir: PathBuf) {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            if let Ok(mut builds) = self.builds() {
                let linting = builds.line.iter().any(|build| build.active && build.lint);
                if !linting && crate::build::compiler_busy() {
                    builds.busy = Instant::now();
                }
                builds.advance();
            }
            if let Err(error) = self.hand_out_warnings(&dir).await {
                eprintln!("lint warnings were not handed out: {error}");
            }
        }
    }

    /// Queue a Snowball entry. Delivery never waits for the ledger.
    fn record(&self, agent: &str, tool: &'static str, input: &str, outcome: String) {
        let Some(snowball) = &self.snowball else {
            return;
        };
        let record = Record {
            agent: agent.into(),
            tool,
            input: input.into(),
            outcome,
        };
        if snowball.send(record).is_err() {
            eprintln!("the snowball writer stopped; {tool} for {agent} was not recorded");
        }
    }

    fn status(&self, args: &Value) -> Result<Value, Status> {
        let doing = cut(field(args, "doing", MAX_TEXT)?, MAX_DOING);
        let mut agents = self.agents()?;
        let agent = agents
            .get_mut(field(args, "id", 128)?)
            .ok_or_else(|| Status::not_found("this agent has not reported in"))?;
        agent.doing = doing;
        agent.seen = Instant::now();
        Ok(json!({}))
    }

    fn bye(&self, args: &Value) -> Result<Value, Status> {
        let id = field(args, "id", 128)?;
        let mut agents = self.agents()?;
        if agents.remove(id).is_some() {
            let left = json!({"from": "relay", "to": "all", "text": format!("{id} left")});
            for (other, agent) in agents.iter_mut() {
                agent.deliver(other, left.clone());
            }
        }
        Ok(json!({}))
    }

    fn dispatch(&self, method: &str, args: &Value) -> Result<Value, Status> {
        match method {
            "hello" => self.hello(args),
            "send" => self.send(args),
            "built" => self.built(args),
            "lint_role" => self.lint_role(args),
            "status" => self.status(args),
            "bye" => self.bye(args),
            "who" => {
                let agents = Self::list(&*self.agents()?, "");
                Ok(json!({"agents": agents, "builds": self.line()?}))
            }
            _ => Err(Status::unimplemented("unknown relay method")),
        }
    }
}

type Stream<T> = Pin<Box<dyn tokio_stream::Stream<Item = Result<T, Status>> + Send>>;

#[tonic::async_trait]
impl server::PluginService for Relay {
    async fn call_method(
        &self,
        request: Request<proto::CallMethodRequest>,
    ) -> Result<Response<proto::CallMethodResponse>, Status> {
        let request = request.into_inner();
        if request.plugin_id != PLUGIN {
            return Err(Status::not_found("only the agent relay is served here"));
        }
        let args = request
            .arguments
            .first()
            .map(from_proto)
            .unwrap_or_else(|| json!({}));
        let result = self.dispatch(&request.method_name, &args)?;
        Ok(Response::new(proto::CallMethodResponse {
            success: true,
            result: Some(to_proto(&result)),
            ..Default::default()
        }))
    }

    type SubscribeSignalsStream = Stream<proto::Signal>;

    /// Push an agent's messages as they are sent. The agent id is the object path.
    async fn subscribe_signals(
        &self,
        request: Request<proto::SubscribeSignalsRequest>,
    ) -> Result<Response<Self::SubscribeSignalsStream>, Status> {
        let request = request.into_inner();
        let id = request.object_path;
        // `build` or `lint`, what is being built and, for a release, its commit.
        if let [kind, what, commit @ ..] = request.signal_names.as_slice()
            && (kind == "build" || kind == "lint")
        {
            if id.is_empty() || id.len() > 128 || what.trim().is_empty() {
                return Err(Status::invalid_argument(
                    "a build needs an agent and a description",
                ));
            }
            let commit = commit.first().map(|commit| cut(commit, 64));
            let rx = self.join_builds(&id, cut(what, MAX_DOING), commit, kind == "lint")?;
            return Ok(Response::new(Box::pin(ReceiverStream::new(rx))));
        }
        let (tx, rx) = mpsc::channel(MAX_QUEUE * 2);
        let mut agents = self.agents()?;
        let agent = agents
            .get_mut(&id)
            .ok_or_else(|| Status::not_found("this agent has not reported in"))?;
        for message in agent.queue.drain(..) {
            let _ = tx.try_send(Ok(signal(&id, &message)));
        }
        agent.live = Some(tx);
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn list_plugins(
        &self,
        _: Request<()>,
    ) -> Result<Response<proto::ListPluginsResponse>, Status> {
        Err(Status::unimplemented(
            "the agent relay serves messages only",
        ))
    }

    async fn get_schema(
        &self,
        _: Request<proto::GetSchemaRequest>,
    ) -> Result<Response<proto::GetSchemaResponse>, Status> {
        Err(Status::unimplemented(
            "the agent relay serves messages only",
        ))
    }

    async fn get_property(
        &self,
        _: Request<proto::GetPropertyRequest>,
    ) -> Result<Response<proto::GetPropertyResponse>, Status> {
        Err(Status::unimplemented(
            "the agent relay serves messages only",
        ))
    }

    async fn set_property(
        &self,
        _: Request<proto::SetPropertyRequest>,
    ) -> Result<Response<proto::SetPropertyResponse>, Status> {
        Err(Status::unimplemented(
            "the agent relay serves messages only",
        ))
    }
}

/// How long a record is kept while the ledger does not answer: a release
/// restarts the bridge for some minutes.
const SEAL_TRIES: u32 = 40;
const SEAL_PAUSE: Duration = Duration::from_secs(30);

/// How the invoke child ended: its exit code, or the signal that killed it.
fn exit_detail(status: &std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt as _;
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit {code}"),
        (None, Some(signal)) => format!("signal {signal}"),
        (None, None) => "terminated".to_owned(),
    }
}

/// The child's stderr as one line of at most 400 characters.
fn stderr_snippet(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let single = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.is_empty() {
        return "<empty>".to_owned();
    }
    let mut chars = single.chars();
    let mut snippet: String = chars.by_ref().take(400).collect();
    if chars.next().is_some() {
        snippet.push('…');
    }
    snippet
}

/// Run one Snowball call. On failure the error says how the child ended and
/// what it wrote to stderr, so a missing receipt can be explained.
async fn snowball(
    invoke: &Path,
    method: &str,
    input: &Value,
) -> std::result::Result<Vec<u8>, String> {
    let mut command = tokio::process::Command::new(invoke);
    command.args(["snowball", method, &input.to_string()]);
    if method != "list_seals" {
        command.arg("--confirm-side-effects");
    }
    let call = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_secs(90), call).await {
        Ok(Ok(output)) if output.status.success() => Ok(output.stdout),
        Ok(Ok(output)) => Err(format!(
            "{method} {}; stderr: {}",
            exit_detail(&output.status),
            stderr_snippet(&output.stderr)
        )),
        Ok(Err(error)) => Err(format!("{method} could not run: {error}")),
        Err(_) => Err(format!("{method} did not answer within 90s")),
    }
}

/// Seal records one at a time through the supported 3tchedFS call. A record is
/// kept until the ledger has it. An uncertain write is looked up by its mark
/// first, so it is never written twice.
async fn seal(invoke: PathBuf, mut records: mpsc::UnboundedReceiver<Record>) {
    let started = std::time::UNIX_EPOCH.elapsed().map_or(0, |t| t.as_millis());
    let mut number = 0u64;
    while let Some(record) = records.recv().await {
        number += 1;
        let mark = format!("[relay {started}-{number}]");
        let entry = json!({"run_id": record.agent, "agent": record.agent, "tool": record.tool,
            "input": record.input, "outcome": format!("{} {mark}", record.outcome), "ok": true});
        let mut last_failure = String::new();
        let mut sealed = match snowball(&invoke, "seal_tool_call", &entry).await {
            Ok(_) => true,
            Err(detail) => {
                last_failure = detail;
                false
            }
        };
        for _ in 0..SEAL_TRIES {
            if sealed {
                break;
            }
            tokio::time::sleep(SEAL_PAUSE).await;
            let run = json!({"run_id": record.agent, "limit": 1});
            match snowball(&invoke, "list_seals", &run).await {
                Ok(ledger) => {
                    if String::from_utf8_lossy(&ledger).contains(&mark) {
                        sealed = true;
                    } else {
                        match snowball(&invoke, "seal_tool_call", &entry).await {
                            Ok(_) => sealed = true,
                            Err(detail) => last_failure = detail,
                        }
                    }
                }
                Err(detail) => last_failure = detail,
            }
        }
        if !sealed {
            eprintln!(
                "snowball did not confirm {} for {} {mark}: {last_failure}",
                record.tool, record.agent
            );
        }
    }
}

pub async fn serve(socket: &Path, snowball: Option<PathBuf>, quiet: Duration) -> Result<()> {
    let dir = socket.parent().context("socket has no directory")?;
    let mode = std::fs::metadata(dir)?.permissions().mode();
    ensure!(
        mode & 0o077 == 0,
        "{} must be private to its owner",
        dir.display()
    );
    if socket.exists() {
        std::fs::remove_file(socket)?;
    }
    let listener = tokio::net::UnixListener::bind(socket)?;
    let mut relay = Relay::default();
    if let Some(invoke) = snowball {
        let (tx, rx) = mpsc::unbounded_channel();
        relay.snowball = Some(tx);
        tokio::spawn(seal(invoke, rx));
    }
    relay.builds()?.quiet = quiet;
    tokio::spawn(relay.clone().watch_idle(dir.to_owned()));
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    tokio::spawn(relay.clone().follow_sessions(home.into()));
    println!("agent relay listening on {}", socket.display());
    tonic::transport::Server::builder()
        .add_service(server::PluginServiceServer::new(relay))
        .serve_with_incoming(UnixListenerStream::new(listener))
        .await?;
    Ok(())
}

pub fn to_proto(value: &Value) -> Proto {
    Proto {
        kind: Some(match value {
            Value::Null => Kind::NullValue(0),
            Value::Bool(value) => Kind::BoolValue(*value),
            Value::Number(value) => Kind::NumberValue(value.as_f64().unwrap_or_default()),
            Value::String(value) => Kind::StringValue(value.clone()),
            Value::Array(items) => Kind::ListValue(ListValue {
                values: items.iter().map(to_proto).collect(),
            }),
            Value::Object(fields) => Kind::StructValue(Struct {
                fields: fields
                    .iter()
                    .map(|(key, value)| (key.clone(), to_proto(value)))
                    .collect(),
            }),
        }),
    }
}

pub fn from_proto(value: &Proto) -> Value {
    match &value.kind {
        None | Some(Kind::NullValue(_)) => Value::Null,
        Some(Kind::BoolValue(value)) => json!(value),
        Some(Kind::NumberValue(value)) => json!(value),
        Some(Kind::StringValue(value)) => json!(value),
        Some(Kind::ListValue(list)) => list.values.iter().map(from_proto).collect(),
        Some(Kind::StructValue(fields)) => Value::Object(
            fields
                .fields
                .iter()
                .map(|(key, value)| (key.clone(), from_proto(value)))
                .collect::<Map<_, _>>(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(relay: &Relay, id: &str, kind: &str) -> Value {
        relay
            .hello(&json!({"id": id, "kind": kind, "cwd": "/srv/git"}))
            .unwrap()
    }

    #[test]
    fn agents_see_each_other_and_get_each_message_once() {
        let relay = Relay::default();
        assert_eq!(hello(&relay, "claude-1", "claude")["others"], json!([]));
        assert_eq!(hello(&relay, "omp-1", "omp")["others"][0]["id"], "claude-1");
        let joined = hello(&relay, "claude-1", "claude");
        assert!(
            joined["messages"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("omp-1 joined")
        );
        relay
            .send(&json!({"from": "claude-1", "to": "omp", "text": "pull dev"}))
            .unwrap();
        assert_eq!(
            hello(&relay, "omp-1", "omp")["messages"][0]["text"],
            "pull dev"
        );
        assert_eq!(hello(&relay, "omp-1", "omp")["messages"], json!([]));
        assert!(
            relay
                .send(&json!({"from": "omp-1", "to": "codex", "text": "x"}))
                .is_err()
        );
    }

    #[test]
    fn what_the_user_types_reaches_every_other_agent_once() {
        let relay = Relay::default();
        let said = |who: &str, text: &str| Said {
            at_ms: memory::now_ms(),
            who: who.into(),
            user: true,
            text: text.into(),
        };
        hello(&relay, "omp-1", "omp");
        hello(&relay, "claude-1", "claude");
        relay
            .hear(
                vec![
                    said("omp-1", "put the desktop on hold"),
                    said("omp-1", "yes"),
                ],
                false,
            )
            .unwrap();
        let heard = hello(&relay, "claude-1", "claude")["said"].clone();
        assert_eq!(heard.as_array().unwrap().len(), 1);
        assert_eq!(heard[0]["text"], "put the desktop on hold");
        assert_eq!(hello(&relay, "claude-1", "claude")["said"], json!([]));
        assert_eq!(hello(&relay, "omp-1", "omp")["said"], json!([]));
        assert_eq!(hello(&relay, "grok-1", "grok")["said"][0]["to"], "omp-1");
    }

    fn event(signal: Option<Result<proto::Signal, Status>>) -> Value {
        from_proto(&signal.unwrap().unwrap().arguments[0])
    }

    #[tokio::test]
    async fn one_build_at_a_time_and_a_dead_agent_gives_up_its_turn() {
        let relay = Relay::default();
        let mut first = relay.join_builds("a", "check".into(), None, false).unwrap();
        let mut second = relay
            .join_builds("b", "release".into(), None, false)
            .unwrap();
        assert_eq!(event(first.recv().await)["turn"], true);
        assert_eq!(event(second.recv().await)["turn"], false);
        assert!(relay.built(&json!({"id": "b", "ok": true})).is_err());
        drop(first);
        assert_eq!(event(second.recv().await)["turn"], true);
    }

    #[tokio::test]
    async fn linting_waits_for_idle_time_and_stops_for_a_build() {
        let relay = Relay::default();
        let mut lint = relay.join_builds("l", "clippy".into(), None, true).unwrap();
        assert_eq!(event(lint.recv().await)["turn"], false);
        relay.builds().unwrap().advance();
        assert!(lint.try_recv().is_err());
        relay.builds().unwrap().quiet = Duration::ZERO;
        relay.builds().unwrap().advance();
        assert_eq!(event(lint.recv().await)["turn"], true);
        let mut build = relay
            .join_builds("b", "release".into(), None, false)
            .unwrap();
        assert_eq!(event(lint.recv().await)["stop"], true);
        assert_eq!(event(build.recv().await)["turn"], false);
        drop(lint);
        assert_eq!(event(build.recv().await)["turn"], true);
    }
}
