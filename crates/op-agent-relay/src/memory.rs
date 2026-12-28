//! Shared memory: what was said in every agent's sessions on this machine.
//!
//! Each tool keeps its own session files. They are read where they are, never
//! copied or indexed. New messages the user types are passed on to the other
//! agents; `recall` searches everything said, by the user or an agent. Tool
//! calls and their output are left out, and text that looks like a credential
//! is removed before anything is shown.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead as _, BufReader, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// Longer lines hold tool output or images, not speech.
const MAX_LINE: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct Said {
    pub at_ms: i64,
    /// The session, under the same id its hook reports.
    pub who: String,
    pub user: bool,
    pub text: String,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tool {
    Claude,
    Omp,
    Codex,
    Cursor,
    Grok,
    Agy,
    Kiro,
    Muse,
}

/// Every tool's session folder under the home directory.
const FOLDERS: [(Tool, &str); 9] = [
    (Tool::Claude, ".claude/projects"),
    (Tool::Omp, ".omp/agent/sessions"),
    (Tool::Codex, ".codex/sessions"),
    (Tool::Cursor, ".cursor/projects"),
    (Tool::Grok, ".grok/sessions"),
    (Tool::Grok, ".grok/agent-host/projects"),
    (Tool::Agy, ".gemini"),
    (Tool::Kiro, ".kiro/sessions"),
    (Tool::Muse, ".local/share/muse/sessions"),
];

/// Tools that keep sessions in a database: id prefix, file, and a query giving
/// time, session, role and text for everything after `:after`.
pub const DATABASES: [(&str, &str, &str); 2] = [
    (
        "opencode",
        ".local/share/opencode/opencode.db",
        "select time_created as at, session_id as session, type as role, \
         coalesce(json_extract(data,'$.text'), (select group_concat(json_extract(value,'$.text'),' ') \
         from json_each(data,'$.content') where json_extract(value,'$.type')='text')) as text \
         from session_message where type in ('user','assistant') and time_created > :after",
    ),
    (
        "hermes",
        ".hermes/state.db",
        "select cast(timestamp*1000 as integer) as at, session_id as session, role, content as text \
         from messages where role in ('user','assistant') and timestamp*1000 > :after",
    ),
];

pub fn now_ms() -> i64 {
    millis(SystemTime::now())
}

fn millis(at: SystemTime) -> i64 {
    at.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|age| i64::try_from(age.as_millis()).ok())
        .unwrap_or_default()
}

/// The id an agent's hook reports for a session.
pub fn agent_id(tool: &str, session: &str, keep: usize) -> String {
    let clean: Vec<char> = session
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let short: String = clean[clean.len().saturating_sub(keep)..].iter().collect();
    format!("{tool}-{short}")
}

/// Text parts of a message, whether it is one string or a list of parts.
fn words(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter(|part| {
                matches!(
                    part["type"].as_str().or_else(|| part["kind"].as_str()),
                    Some("text" | "input_text" | "output_text")
                )
            })
            .filter_map(|part| part["text"].as_str().or_else(|| part["data"].as_str()))
            // Tools wrap what they add themselves in tags of their own.
            .filter(|text| !text.trim_start().starts_with("<system-reminder>"))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn inside<'a>(text: &'a str, tag: &str) -> &'a str {
    text.split_once(&format!("<{tag}>"))
        .and_then(|(_, rest)| rest.split_once(&format!("</{tag}>")))
        .map_or(text, |(inner, _)| inner)
}

pub fn time(value: &Value) -> Option<i64> {
    if let Some(text) = value.as_str() {
        return chrono::DateTime::parse_from_rfc3339(text)
            .ok()
            .map(|at| at.timestamp_millis());
    }
    let at = value.as_i64()?;
    Some(match at {
        // Seconds, milliseconds, microseconds or nanoseconds.
        ..100_000_000_000 => at * 1000,
        100_000_000_000..100_000_000_000_000 => at,
        100_000_000_000_000..100_000_000_000_000_000 => at / 1000,
        _ => at / 1_000_000,
    })
}

/// Cursor writes "Saturday, Nov 21, 2026, 12:27 AM (UTC-5)".
fn cursor_time(text: &str) -> Option<i64> {
    let (at, zone) = text.trim().strip_suffix(')')?.split_once(" (UTC")?;
    let at = chrono::NaiveDateTime::parse_from_str(at, "%A, %b %d, %Y, %I:%M %p").ok()?;
    let hours: i64 = if zone.is_empty() {
        0
    } else {
        zone.parse().ok()?
    };
    Some(at.and_utc().timestamp_millis() - hours * 60 * 60 * 1000)
}

struct Session {
    tool: Tool,
    /// The session's id, from its file name.
    name: String,
    /// The file is a helper agent's: its "user" is another agent.
    helper: bool,
}

/// What one line of a session file says, if it says anything.
fn said(session: &Session, line: &Value, written: i64) -> Option<Said> {
    let mut name = session.name.as_str();
    let (tool, user, text, at) = match session.tool {
        Tool::Claude => {
            name = line["sessionId"].as_str().unwrap_or(name);
            let at = time(&line["timestamp"]);
            let queued = &line["attachment"];
            if queued["type"] == "queued_command" {
                // Typed while the agent was working.
                let human = queued["origin"]["kind"] == "human";
                (
                    "claude",
                    human.then_some(true)?,
                    words(&queued["prompt"]),
                    at,
                )
            } else {
                let user = match line["type"].as_str()? {
                    "user" if line["origin"]["kind"] == "human" && line["isMeta"] != true => true,
                    "assistant" => false,
                    _ => return None,
                };
                ("claude", user, words(&line["message"]["content"]), at)
            }
        }
        Tool::Omp => {
            let message = &line["message"];
            let user = match message["role"].as_str()? {
                "user" if message["attribution"] == "user" => true,
                "assistant" => false,
                _ => return None,
            };
            (
                "omp",
                user,
                words(&message["content"]),
                time(&line["timestamp"]),
            )
        }
        Tool::Codex => {
            let message = &line["payload"];
            let user = match message["role"].as_str()? {
                "user" => true,
                "assistant" => false,
                _ => return None,
            };
            let text = words(&message["content"]);
            // Codex files its own setup text under the user's name.
            if user && (text.starts_with('<') || text.starts_with("# AGENTS.md")) {
                return None;
            }
            ("codex", user, text, time(&line["timestamp"]))
        }
        Tool::Cursor | Tool::Grok => {
            let tool = if session.tool == Tool::Cursor {
                "cursor"
            } else {
                "grok"
            };
            if let Some(prompt) = line["prompt"].as_str() {
                name = line["session_id"].as_str()?;
                (tool, true, prompt.to_owned(), time(&line["timestamp"]))
            } else {
                let user = match line["role"].as_str()? {
                    // Grok's prompt history already has these, with their time.
                    "user" if session.tool == Tool::Cursor => true,
                    "assistant" => false,
                    _ => return None,
                };
                let text = words(&line["message"]["content"]);
                let at = cursor_time(inside(&text, "timestamp"));
                (tool, user, inside(&text, "user_query").to_owned(), at)
            }
        }
        Tool::Agy => {
            let user = match line["source"].as_str()? {
                "USER_EXPLICIT" => true,
                "MODEL" => false,
                _ => return None,
            };
            let text = line["content"].as_str()?;
            let text = inside(text, "USER_REQUEST").to_owned();
            ("agy", user, text, time(&line["created_at"]))
        }
        Tool::Kiro => {
            let user = match line["kind"].as_str()? {
                "Prompt" => true,
                "AssistantMessage" => false,
                _ => return None,
            };
            let data = &line["data"];
            (
                "kiro",
                user,
                words(&data["content"]),
                time(&data["meta"]["timestamp"]),
            )
        }
        Tool::Muse => {
            let kind = line["payload_type"].as_str()?;
            if kind != "runtime.user_intent.accepted" {
                return None;
            }
            let text = words(&line["payload"]["refill_blocks"]);
            ("muse", true, text, time(&line["recorded_at"]))
        }
    };
    let text = text.trim();
    // What still opens with a tag was put there by the tool, not typed.
    if text.is_empty() || (user && (session.helper || text.starts_with('<'))) {
        return None;
    }
    Some(Said {
        at_ms: at.unwrap_or(written),
        who: agent_id(tool, name, 8),
        user,
        text: text.to_owned(),
    })
}

/// Say which session a file belongs to, or that it is not a session file.
fn session(tool: Tool, path: &Path, root: &Path) -> Option<Session> {
    let stem = path.file_stem()?.to_str()?;
    if path.extension()? != "jsonl" || stem.starts_with("__") {
        return None;
    }
    let depth = path.strip_prefix(root).ok()?.components().count();
    let all = path.to_str()?;
    let folder = path.parent()?.file_name()?.to_str()?;
    let (name, helper) = match tool {
        Tool::Claude => (stem, depth > 2),
        Tool::Omp => (stem.rsplit('_').next()?, depth > 2),
        Tool::Codex | Tool::Kiro => (stem, false),
        Tool::Cursor | Tool::Grok => {
            if !all.contains("agent-transcripts") && stem != "prompt_history" {
                return None;
            }
            (stem, all.contains("/subagents/"))
        }
        Tool::Agy => {
            let brain = all.split_once("/brain/")?.1;
            if stem != "transcript" {
                return None;
            }
            (brain.split('/').next()?, false)
        }
        Tool::Muse => (folder, false),
    };
    Some(Session {
        tool,
        name: name.to_owned(),
        helper,
    })
}

fn walk(dir: &Path, depth: usize, found: &mut dyn FnMut(PathBuf, i64, u64)) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() && depth > 0 {
            walk(&entry.path(), depth - 1, found);
        } else if kind.is_file()
            && entry.path().extension().is_some_and(|ext| ext == "jsonl")
            && let Ok(meta) = entry.metadata()
        {
            let written = meta.modified().map(millis).unwrap_or_default();
            found(entry.path(), written, meta.len());
        }
    }
}

pub struct Log {
    pub path: PathBuf,
    session: Session,
    written: i64,
    pub len: u64,
}

pub fn logs(home: &Path, since: i64) -> Vec<Log> {
    let mut logs = Vec::new();
    for (tool, folder) in FOLDERS {
        let root = home.join(folder);
        walk(&root, 8, &mut |path, written, len| {
            if written >= since
                && let Some(session) = session(tool, &path, &root)
            {
                logs.push(Log {
                    path,
                    session,
                    written,
                    len,
                });
            }
        });
    }
    logs
}

/// Read whole lines from `from`; returns where the last whole line ended.
pub fn read(
    log: &Log,
    from: u64,
    wanted: &dyn Fn(&str) -> bool,
    out: &mut Vec<Said>,
) -> Result<u64> {
    let mut file = File::open(&log.path)?;
    file.seek(SeekFrom::Start(from))?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let (mut at, mut raw) = (from, Vec::new());
    loop {
        raw.clear();
        let size = reader.read_until(b'\n', &mut raw)?;
        if raw.last() != Some(&b'\n') {
            return Ok(at);
        }
        at += u64::try_from(size)?;
        if raw.len() > MAX_LINE {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&raw) else {
            continue;
        };
        if wanted(line)
            && let Ok(value) = serde_json::from_str::<Value>(line)
        {
            out.extend(said(&log.session, &value, log.written));
        }
    }
}

/// New rows of one database, read through the `sqlite3` program, read-only.
pub fn rows(home: &Path, at: usize, after: i64) -> Result<Vec<Said>> {
    let (tool, file, query) = DATABASES[at];
    let path = home.join(file);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let output = std::process::Command::new("sqlite3")
        .args(["-readonly", "-json", "-cmd", ".timeout 2000"])
        .arg(&path)
        .arg(query.replace(":after", &after.to_string()))
        .output()
        .context("sqlite3 did not start")?;
    ensure!(
        output.status.success(),
        "{tool}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    if output.stdout.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<Value> = serde_json::from_slice(&output.stdout)?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let text = row["text"].as_str()?.trim();
            (!text.is_empty()).then(|| Said {
                at_ms: row["at"].as_i64().unwrap_or_default(),
                who: agent_id(tool, row["session"].as_str().unwrap_or_default(), 8),
                user: row["role"] == "user",
                text: text.to_owned(),
            })
        })
        .collect())
}

/// Follows every session and gives back what the user typed since last time.
pub struct Watch {
    home: PathBuf,
    read_to: HashMap<PathBuf, u64>,
    rows_to: [i64; DATABASES.len()],
    /// A resumed or forked session repeats older messages.
    seen: HashSet<(i64, String)>,
}

impl Watch {
    pub fn new(home: PathBuf) -> Self {
        let since = now_ms() - 2 * DAY_MS;
        Self {
            home,
            read_to: HashMap::new(),
            rows_to: [since; DATABASES.len()],
            seen: HashSet::new(),
        }
    }

    pub fn poll(&mut self) -> Vec<Said> {
        let since = now_ms() - 2 * DAY_MS;
        let mut found = Vec::new();
        for log in logs(&self.home, since) {
            let from = self.read_to.get(&log.path).copied().unwrap_or(0);
            // A file that shrank was rewritten.
            let from = if log.len < from { 0 } else { from };
            if log.len == from {
                continue;
            }
            // A user line names its author; skip parsing everything else.
            let wanted = |line: &str| {
                [
                    "\"user\"",
                    "\"human\"",
                    "USER_EXPLICIT",
                    "\"prompt\"",
                    "\"Prompt\"",
                    "user_intent",
                ]
                .iter()
                .any(|mark| line.contains(mark))
            };
            match read(&log, from, &wanted, &mut found) {
                Ok(to) => {
                    self.read_to.insert(log.path, to);
                }
                Err(error) => eprintln!("a session could not be read: {error}"),
            }
        }
        for (at, last) in self.rows_to.iter_mut().enumerate() {
            match rows(&self.home, at, *last) {
                Ok(rows) => {
                    *last = rows.iter().map(|row| row.at_ms).fold(*last, i64::max);
                    found.extend(rows);
                }
                Err(error) => eprintln!("a session database could not be read: {error}"),
            }
        }
        found.retain(|said| {
            said.user && said.at_ms >= since && self.seen.insert((said.at_ms, said.text.clone()))
        });
        self.seen.retain(|(at, _)| *at >= since);
        found.sort_by_key(|said| said.at_ms);
        found
    }
}

/// Search everything said in the last `days`, best matches first.
pub fn recall(home: &Path, query: &str, days: u32, except: Option<&str>) -> Result<Vec<Said>> {
    let mut terms: Vec<String> = query
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_' | '.'))
        .filter(|word| word.len() > 2)
        .map(str::to_lowercase)
        .collect();
    terms.sort_unstable();
    terms.dedup();
    ensure!(!terms.is_empty(), "give at least one word of three letters");
    let since = now_ms() - i64::from(days) * DAY_MS;
    let score = |text: &str| {
        let text = text.to_lowercase();
        terms
            .iter()
            .filter(|term| text.contains(term.as_str()))
            .count()
    };
    let wanted = |line: &str| score(line) > 0;
    let queue = Mutex::new(logs(home, since));
    let found = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let mut out = Vec::new();
                while let Some(log) = queue.lock().ok().and_then(|mut queue| queue.pop()) {
                    if let Err(error) = read(&log, 0, &wanted, &mut out) {
                        eprintln!("{}: {error}", log.path.display());
                    }
                }
                if let Ok(mut found) = found.lock() {
                    found.append(&mut out);
                }
            });
        }
    });
    let mut found = found.into_inner().unwrap_or_default();
    for at in 0..DATABASES.len() {
        match rows(home, at, since) {
            Ok(rows) => found.extend(rows),
            Err(error) => eprintln!("{error}"),
        }
    }
    // One entry per distinct text; the most words win, then the user, then the newest.
    let mut best: BTreeMap<String, (usize, Said)> = BTreeMap::new();
    for said in found {
        let score = score(&said.text);
        if score == 0 || said.at_ms < since || except == Some(said.who.as_str()) {
            continue;
        }
        best.entry(said.text.clone()).or_insert((score, said));
    }
    let mut best: Vec<_> = best.into_values().collect();
    best.sort_by_key(|(score, said)| std::cmp::Reverse((*score, said.user, said.at_ms)));
    Ok(best
        .into_iter()
        .take(12)
        .map(|(_, mut said)| {
            said.text = excerpt(&said.text, &terms);
            said
        })
        .collect())
}

/// The part of a long text around its first matching word.
fn excerpt(text: &str, terms: &[String]) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    let hit = words
        .iter()
        .position(|word| {
            let word = word.to_lowercase();
            terms.iter().any(|term| word.contains(term.as_str()))
        })
        .unwrap_or(0);
    let start = hit.saturating_sub(25);
    let end = (hit + 60).min(words.len());
    // Clean the whole text first: a label just before the cut still counts.
    let clean = redact(text);
    let clean: Vec<&str> = clean.split(' ').collect();
    clean[start.min(clean.len())..end.min(clean.len())].join(" ")
}

/// Remove what looks like a credential, and put the text on one line, word for
/// word. This catches common shapes; it cannot know every secret.
pub fn redact(text: &str) -> String {
    let mut hide_next = 0;
    text.split_whitespace()
        .map(|word| {
            let hidden = hide_next > 0;
            hide_next -= i32::from(hidden);
            let bare = word.trim_matches(|c: char| !c.is_alphanumeric());
            let lower = word.to_lowercase();
            let label = [
                "password",
                "passwd",
                "passphrase",
                "secret",
                "token",
                "api_key",
                "apikey",
                "api-key",
                "bearer",
                "authorization",
                "genesis",
                "sealed_id",
            ]
            .iter()
            .any(|label| lower.contains(label));
            if label {
                if let Some((name, value)) = word.split_once(['=', ':']) {
                    let next = value
                        .trim_matches(|c: char| !c.is_alphanumeric())
                        .is_empty();
                    // "Authorization: Bearer x" and "password: is x" take two words.
                    hide_next = if next { 2 } else { 0 };
                    return if next {
                        word.to_owned()
                    } else {
                        format!("{name}=[removed]")
                    };
                }
                let pass = ["bearer", "password", "passwd", "passphrase"];
                if pass.iter().any(|label| lower.contains(label)) {
                    hide_next = 2;
                }
                return word.to_owned();
            }
            // Links can carry a key in any part after the host.
            if let Some((scheme, rest)) = word.split_once("://") {
                let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
                let host = host.rsplit('@').next().unwrap_or_default();
                return format!("{scheme}://{host}/…");
            }
            let mixed = bare.chars().any(|c| c.is_ascii_digit())
                && bare.chars().any(|c| c.is_ascii_alphabetic());
            let long = bare.split(['/', '.']).any(|part| part.len() >= 24) && mixed;
            let known = [
                "sk-",
                "ghp_",
                "gho_",
                "github_pat_",
                "xox",
                "AKIA",
                "AIza",
                "hf_",
            ]
            .iter()
            .any(|start| bare.starts_with(start) && bare.len() > 12);
            if hidden || long || known {
                "[removed]".into()
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub const POLL: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn of(tool: Tool) -> Session {
        Session {
            tool,
            name: "01a2ba08-b90d-72e6-9bf1-ea2d74d45d33".into(),
            helper: false,
        }
    }

    #[test]
    fn only_words_the_user_typed_count_as_the_users() {
        let omp = |by: &str| {
            json!({"timestamp": "2026-12-28T00:26:00Z", "message": {
            "role": "user", "attribution": by, "content": [{"type": "text", "text": "exclude desktop"}]}})
        };
        let typed = said(&of(Tool::Omp), &omp("user"), 0).unwrap();
        assert_eq!((typed.who.as_str(), typed.user), ("omp-74d45d33", true));
        assert_eq!(said(&of(Tool::Omp), &omp("agent"), 0), None);
        let helper = Session {
            helper: true,
            ..of(Tool::Omp)
        };
        assert_eq!(said(&helper, &omp("user"), 0), None);
        let notice = json!({"type": "user", "origin": {"kind": "task-notification"},
            "message": {"content": "done"}});
        assert_eq!(said(&of(Tool::Claude), &notice, 0), None);
    }

    #[test]
    fn credentials_are_removed() {
        for secret in [
            "password: hunter2",
            "the password is hunter2",
            "API_KEY=abc123",
            "Authorization: Bearer abc",
            "ghp_abcdefghijkl1234",
            "3f786850e387550fdab836ed7e6dc881de23001b",
            "see https://host.example/join/room#key1",
        ] {
            let clean = redact(secret);
            for part in ["hunter2", "abc", "ghp_", "3f78", "key1"] {
                assert!(!clean.contains(part), "{clean}");
            }
        }
        assert_eq!(
            redact("the desktop is\nput on hold"),
            "the desktop is put on hold"
        );
    }
}
