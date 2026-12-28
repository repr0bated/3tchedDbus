//! Conversations become memories as they come in, through the sealed
//! `cognitive.memory_store` method: Cozo keeps each one under its session and
//! time, and Voyage and Qdrant make it findable by meaning. Only what was said
//! is stored, with anything that looks like a credential removed. How far each
//! session was read is kept on disk, and a session moves on only after its
//! receipts, so a failed call is made again later. The key names the session
//! and time, so a memory stored again replaces itself.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::memory::{self, Said};

/// Every conversation memory's key starts with this.
const KEY: &str = "conversation/";
/// One pass per conversation at most this often, so a memory holds an
/// exchange and not a single line.
const EVERY: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(120);
const CALL_LIMIT: Duration = Duration::from_secs(180);
/// One memory has one vector, so it stays about one thing.
const MAX_MEMORY: usize = 4_000;
/// A longer message is a pasted file or log, not speech.
const MAX_MESSAGE: usize = 16_000;

#[derive(Debug, PartialEq)]
pub struct Memory {
    pub key: String,
    pub text: String,
    pub tags: Vec<String>,
}

/// The longest start of `text` that fits, cut at a space where there is one.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let end = text[..end]
        .rfind(char::is_whitespace)
        .filter(|at| *at > 0)
        .unwrap_or(end);
    &text[..end]
}

/// Group messages of one source, in order, into exchanges: what the user said
/// and the answers up to the next thing they said.
pub fn memories(said: &[Said]) -> Vec<Memory> {
    let mut found: Vec<Memory> = Vec::new();
    let mut keys = HashMap::new();
    let mut who = "";
    let mut answered = false;
    for said in said {
        let clean = memory::redact(cut(&said.text, MAX_MESSAGE));
        if clean.is_empty() {
            continue;
        }
        let speaker = if said.user { "the user, to " } else { "" };
        let text = format!("{speaker}{}: {clean}", said.who);
        let mut rest = text.as_str();
        let mut joins = who == said.who && !(said.user && answered);
        while !rest.is_empty() {
            let part = cut(rest, MAX_MEMORY);
            rest = rest[part.len()..].trim_start();
            match found.last_mut() {
                Some(last) if joins && last.text.len() + part.len() < MAX_MEMORY => {
                    last.text.push('\n');
                    last.text.push_str(part);
                }
                _ => {
                    let at = chrono::DateTime::from_timestamp_millis(said.at_ms)
                        .unwrap_or_default()
                        .format("%Y-%m-%dT%H:%M:%S%.3fZ");
                    let key = format!("{KEY}{}/{at}", said.who);
                    let part_of = keys.entry(key.clone()).or_insert(0);
                    *part_of += 1;
                    let tool = said.who.split('-').next().unwrap_or_default();
                    found.push(Memory {
                        key: if *part_of > 1 {
                            format!("{key}/{part_of}")
                        } else {
                            key
                        },
                        text: part.to_owned(),
                        tags: vec![
                            "conversation".into(),
                            format!("session:{}", said.who),
                            format!("tool:{tool}"),
                        ],
                    });
                }
            }
            joins = true;
        }
        answered = !said.user;
        who = &said.who;
    }
    found
}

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

async fn call(invoke: &Path, method: &str, args: &Value, confirm: bool) -> Result<Value> {
    let mut command = tokio::process::Command::new(invoke);
    command.args(["cognitive", method, &args.to_string()]);
    if confirm {
        command.arg("--confirm-side-effects");
    }
    command.stdin(Stdio::null()).kill_on_drop(true);
    let output = tokio::time::timeout(CALL_LIMIT, command.output())
        .await
        .with_context(|| format!("{method} did not answer"))??;
    let answer: Value = serde_json::from_slice(&output.stdout).map_err(|error| {
        anyhow::anyhow!(
            "{method} gave no receipt: {error}; {}; stderr: {}",
            exit_detail(&output.status),
            stderr_snippet(&output.stderr)
        )
    })?;
    ensure!(answer["result"]["success"] == true, "{method} was refused");
    Ok(answer["result"]["result"].clone())
}

async fn send(invoke: &Path, memory: &Memory) -> Result<()> {
    // The bridge puts it in the caller's own namespace, whatever is asked.
    let args = json!({"namespace": "conversations", "key": memory.key,
        "value": memory.text, "tags": memory.tags, "semantic": true});
    let done = call(invoke, "memory_store", &args, true).await?;
    ensure!(
        done["key"] == memory.key.as_str() && done["semantic_mirrored"] == true,
        "the memory was not stored with its vector"
    );
    Ok(())
}

/// Memories found by meaning: where each is from, and the words.
pub async fn search(invoke: &Path, query: &str) -> Result<Vec<(String, String)>> {
    let args = json!({"query": query, "limit": 8});
    let found = call(invoke, "memory_semantic_query", &args, false).await?;
    Ok(found["results"]
        .as_array()
        .context("memory_semantic_query gave no results")?
        .iter()
        .filter_map(|hit| {
            let key = hit["payload"]["entry_key"].as_str()?;
            Some((
                key.strip_prefix(KEY).unwrap_or(key).to_owned(),
                hit["payload"]["content"].as_str()?.to_owned(),
            ))
        })
        .collect())
}

/// How far each source was indexed.
#[derive(Default)]
struct Progress {
    file: PathBuf,
    read_to: BTreeMap<String, u64>,
    rows_to: BTreeMap<String, i64>,
    /// Collected conversations already sent.
    history: BTreeSet<String>,
    /// The last memory sent of a source that is not finished.
    partial: BTreeMap<String, String>,
}

impl Progress {
    fn load(file: PathBuf) -> Result<Self> {
        let value: Value = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("{} is damaged", file.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => json!({}),
            Err(error) => return Err(error.into()),
        };
        let map = |name: &str| value[name].as_object().cloned().unwrap_or_default();
        Ok(Self {
            file,
            read_to: map("read_to")
                .into_iter()
                .filter_map(|(path, at)| Some((path, at.as_u64()?)))
                .collect(),
            rows_to: map("rows_to")
                .into_iter()
                .filter_map(|(tool, at)| Some((tool, at.as_i64()?)))
                .collect(),
            history: value["history"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|id| Some(id.as_str()?.to_owned()))
                .collect(),
            partial: map("partial")
                .into_iter()
                .filter_map(|(source, key)| Some((source, key.as_str()?.to_owned())))
                .collect(),
        })
    }

    fn save(&self) -> Result<()> {
        let value = json!({"read_to": self.read_to, "rows_to": self.rows_to,
            "history": self.history, "partial": self.partial});
        std::fs::create_dir_all(self.file.parent().context("state file has no directory")?)?;
        let new = self.file.with_extension("new");
        std::fs::write(&new, value.to_string())?;
        std::fs::rename(new, &self.file)?;
        Ok(())
    }

    /// What of `memories` is still to send. The last one sent goes again, as an
    /// answer may have been added to it since; stored again, it replaces itself.
    fn unsent<'a>(&self, source: &str, memories: &'a [Memory]) -> &'a [Memory] {
        let from = self
            .partial
            .get(source)
            .and_then(|key| memories.iter().position(|memory| memory.key == *key));
        &memories[from.unwrap_or(0)..]
    }

    /// Send the memories of one source, in order, and note each one, so a failed
    /// call goes on from there and not from the start.
    async fn send_all(&mut self, invoke: &Path, source: &str, memories: &[Memory]) -> Result<()> {
        for memory in self.unsent(source, memories) {
            send(invoke, memory).await?;
            self.partial.insert(source.to_owned(), memory.key.clone());
            self.save()?;
        }
        self.partial.remove(source);
        Ok(())
    }
}

/// One conversation of the set collected for NotebookLM.
fn collected(path: &Path) -> Result<(String, Vec<Said>)> {
    let value: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let cli = value["source"]["cli"].as_str().unwrap_or("collected");
    let session = value["session"]["id"].as_str().context("no session id")?;
    let started = &value["session"]["started_at"];
    let messages = value["messages"].as_array().context("no messages")?;
    let mut at_ms = memory::time(started).unwrap_or_default();
    let mut said = Vec::new();
    for message in messages {
        let user = match message["role"].as_str() {
            Some("user") => true,
            Some("assistant") => false,
            _ => continue,
        };
        let text = message["text"].as_str().unwrap_or_default().trim();
        at_ms = memory::time(&message["timestamp"]).unwrap_or(at_ms);
        if text.is_empty()
            || message["kind"].as_str().is_some_and(|kind| kind != "message")
            // A tool's own setup text, or one omp agent briefing another.
            || (user && (text.starts_with('<') || (cli == "omp" && text.len() > 3000)))
        {
            continue;
        }
        said.push(Said {
            at_ms,
            who: memory::agent_id(cli, session, 8),
            user,
            text: text.to_owned(),
        });
    }
    Ok((format!("{cli}:{session}:{}", messages.len()), said))
}

fn json_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            json_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "json") {
            found.push(path);
        }
    }
}

/// Send every conversation in as it is written; when there is nothing new,
/// send one collected conversation.
pub async fn follow(invoke: PathBuf, home: PathBuf, since: i64, history: Option<PathBuf>) {
    let file = home.join(".local/state/op-agent-relay/indexed.json");
    let mut progress = match Progress::load(file) {
        Ok(progress) => progress,
        Err(error) => return eprintln!("conversations are not indexed: {error:#}"),
    };
    let mut old = Vec::new();
    if let Some(dir) = history {
        json_files(&dir, &mut old);
        old.sort();
    }
    let mut sent: HashMap<String, Instant> = HashMap::new();
    loop {
        match new_messages(&invoke, &home, since, &mut progress, &mut sent).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) => {
                eprintln!("conversation indexing waits: {error:#}");
                tokio::time::sleep(RETRY).await;
                continue;
            }
        }
        let Some(path) = old.pop() else {
            tokio::time::sleep(memory::POLL).await;
            continue;
        };
        match collected(&path) {
            Ok((id, _)) if progress.history.contains(&id) => {}
            Ok((id, said)) => {
                let result = async {
                    progress.send_all(&invoke, &id, &memories(&said)).await?;
                    progress.history.insert(id);
                    progress.save()
                }
                .await;
                if let Err(error) = result {
                    eprintln!("collected conversation waits: {error:#}");
                    old.push(path);
                    tokio::time::sleep(RETRY).await;
                }
            }
            Err(error) => eprintln!("{}: {error:#}", path.display()),
        }
    }
}

/// Send what is new in one source; false when nothing is due.
async fn new_messages(
    invoke: &Path,
    home: &Path,
    since: i64,
    progress: &mut Progress,
    sent: &mut HashMap<String, Instant>,
) -> Result<bool> {
    let due = |sent: &HashMap<String, Instant>, source: &str| {
        sent.get(source).is_none_or(|at| at.elapsed() >= EVERY)
    };
    for log in memory::logs(home, since) {
        let source = log.path.display().to_string();
        let from = progress.read_to.get(&source).copied().unwrap_or(0);
        // A file that shrank was rewritten.
        let from = if log.len < from { 0 } else { from };
        if log.len == from || !due(sent, &source) {
            continue;
        }
        let (said, to) = tokio::task::spawn_blocking(move || {
            let mut said = Vec::new();
            memory::read(&log, from, &|_| true, &mut said).map(|to| (said, to))
        })
        .await??;
        let new: Vec<Said> = said
            .into_iter()
            .filter(|said| said.at_ms >= since)
            .collect();
        progress.send_all(invoke, &source, &memories(&new)).await?;
        sent.insert(source.clone(), Instant::now());
        if progress.read_to.insert(source, to) != Some(to) {
            progress.save()?;
        }
        if !new.is_empty() {
            return Ok(true);
        }
    }
    for (at, (tool, _, _)) in memory::DATABASES.iter().enumerate() {
        if !due(sent, tool) {
            continue;
        }
        sent.insert((*tool).to_owned(), Instant::now());
        let after = progress.rows_to.get(*tool).copied().unwrap_or(since);
        let home = home.to_owned();
        let mut rows =
            tokio::task::spawn_blocking(move || memory::rows(&home, at, after)).await??;
        let Some(last) = rows.iter().map(|row| row.at_ms).max() else {
            continue;
        };
        rows.sort_by(|a, b| (&a.who, a.at_ms).cmp(&(&b.who, b.at_ms)));
        for memory in memories(&rows) {
            send(invoke, &memory).await?;
        }
        progress.rows_to.insert((*tool).to_owned(), last);
        progress.save()?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn say(who: &str, user: bool, text: &str) -> Said {
        Said {
            at_ms: 1_798_000_000_000,
            who: who.into(),
            user,
            text: text.into(),
        }
    }

    #[test]
    fn a_memory_is_one_exchange_of_one_session_without_secrets() {
        let said = [
            say("omp-1", true, "put the desktop on hold"),
            say("omp-1", false, "On hold. password: hunter22"),
            say("omp-1", true, "next"),
            say("claude-2", true, "status"),
        ];
        let found = memories(&said);
        assert_eq!(found.len(), 3);
        assert!(found[0].key.starts_with("conversation/omp-1/20"));
        assert!(
            found[0]
                .text
                .starts_with("the user, to omp-1: put the desktop on hold\nomp-1: On hold.")
        );
        assert!(!found[0].text.contains("hunter22"));
        assert_eq!(
            found[2].tags,
            ["conversation", "session:claude-2", "tool:claude"]
        );
        assert_ne!(found[0].key, found[1].key, "the same moment, two memories");
        assert_eq!(found, memories(&said), "stored again, it replaces itself");
    }

    #[test]
    fn a_failed_session_goes_on_from_the_last_memory_sent() {
        let said = [
            say("omp-1", true, "one"),
            say("omp-1", false, "answer"),
            say("omp-1", true, "two"),
            say("omp-1", false, "answer"),
            say("omp-1", true, "three"),
        ];
        let found = memories(&said);
        let mut progress = Progress::default();
        assert_eq!(progress.unsent("log", &found).len(), 3);
        progress.partial.insert("log".into(), found[1].key.clone());
        assert_eq!(progress.unsent("log", &found), &found[1..]);
        assert_eq!(progress.unsent("other", &found).len(), 3);
        progress.partial.insert("log".into(), "gone".into());
        assert_eq!(progress.unsent("log", &found).len(), 3);
    }

    #[test]
    fn long_talk_becomes_several_memories_and_loses_nothing() {
        let found = memories(&[say("omp-1", false, &"word ".repeat(3000))]);
        assert!(found.len() > 1);
        assert!(found.iter().all(|memory| memory.text.len() <= MAX_MEMORY));
        let words: usize = found.iter().map(|m| m.text.matches("word").count()).sum();
        assert_eq!(words, 3000);
        let keys: BTreeSet<_> = found.iter().map(|memory| &memory.key).collect();
        assert_eq!(keys.len(), found.len());
        memories(&[say("omp-1", false, &"é".repeat(MAX_MESSAGE))]);
    }

    #[test]
    fn progress_survives_a_restart_and_damage_is_not_a_fresh_start() {
        let dir = std::env::temp_dir().join(format!("relay-index-{}", std::process::id()));
        let file = dir.join("indexed.json");
        let mut progress = Progress::load(file.clone()).unwrap();
        progress.read_to.insert("a".into(), 7);
        progress.rows_to.insert("hermes".into(), 9);
        progress.history.insert("x".into());
        progress.save().unwrap();
        let again = Progress::load(file.clone()).unwrap();
        assert_eq!(again.read_to["a"], 7);
        assert_eq!(again.rows_to["hermes"], 9);
        assert!(again.history.contains("x"));
        std::fs::write(&file, "{").unwrap();
        assert!(Progress::load(file).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn collected_conversations_keep_speech_only() {
        let file =
            std::env::temp_dir().join(format!("relay-collected-{}.json", std::process::id()));
        let value = json!({"source": {"cli": "omp"}, "session": {"id": "abcdef0123456789",
            "started_at": "2026-12-01T00:00:00Z"}, "messages": [
            {"role": "user", "kind": "message", "text": "fix the door"},
            {"role": "tool", "kind": "tool_result", "text": "output"},
            {"role": "user", "kind": "message", "text": "x".repeat(4000)},
            {"role": "assistant", "kind": "message", "text": "Fixed."}]});
        std::fs::write(&file, value.to_string()).unwrap();
        let (id, said) = collected(&file).unwrap();
        std::fs::remove_file(file).unwrap();
        assert_eq!(id, "omp:abcdef0123456789:4");
        let said: Vec<_> = said.iter().map(|said| said.text.as_str()).collect();
        assert_eq!(said, ["fix the door", "Fixed."]);
    }
}
