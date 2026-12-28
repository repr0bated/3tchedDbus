//! In-process JEV admission for a user message or a tool call.
//!
//! `jev::dispatch` is a library call, the same one the SDK arms use. This
//! module does not `call_nested` and does not open a provider connection.
//! The verdict is only admit or refuse. It does not grade an answer.

use std::collections::BTreeMap;

use anyhow::{Context as _, ensure};
use op_agents::judgment::{NO_BELOW, Question, YES_ABOVE};
use op_plugins::state_plugins::sdk_cli::SdkCliState;
use serde_json::{Value, json};

use crate::runtime::{BackendContext, Runtime, RuntimeError};

pub(crate) enum Verdict {
    Admit,
    Refuse(String),
}

/// Admit only when every configured question passes for `text`.
/// A missing seal is an error (the caller refuses before any effect). A judge
/// that does not return a verdict is a refusal. The reason names the failed
/// question and never echoes `text`.
pub(crate) async fn admit(
    ctx: &BackendContext<'_>,
    subject: &str,
    text: &str,
) -> Result<Verdict, RuntimeError> {
    let source = crate::runtime_chat::sealed_jev_source(ctx)?;
    let (kind, state) = judgment_request(subject, text);
    Ok(judge(&source, kind, state, false).await.0)
}

/// Optional context selection shares the message judgment, not its refusal rules.
pub(crate) async fn admit_turn(
    ctx: &BackendContext<'_>,
    text: &str,
    consider_canvas: bool,
) -> Result<(Verdict, bool), RuntimeError> {
    let source = crate::runtime_chat::sealed_jev_source(ctx)?;
    let (kind, state) = judgment_request("user message", text);
    Ok(judge(&source, kind, state, consider_canvas).await)
}

/// Run one typed atomic judgment request through the configured JEV owner.
/// No provider alias, route or question comes from the caller.
pub(crate) async fn judge_system_one(
    runtime: &Runtime,
    request: &op_agents::judgment::SystemOneInput,
) -> Result<op_agents::judgment::SystemOneOutput, RuntimeError> {
    request.validate().map_err(RuntimeError::before_effect)?;
    let source = sealed_source(runtime)?;
    let args = json!({
        "state": request.state,
        "questions": request.questions,
    });
    let judgment = op_plugins::state_plugins::jev::dispatch("judge", &args, &source)
        .await
        .map_err(|_| RuntimeError::review("judgment unavailable"))?;
    serde_json::from_value(judgment).map_err(|_| RuntimeError::review("judgment malformed"))
}

/// Same gate for a tool call, which has no backend context of its own.
pub(crate) async fn admit_sealed(
    runtime: &Runtime,
    subject: &str,
    text: &str,
) -> Result<Verdict, RuntimeError> {
    let source = sealed_source(runtime)?;
    let (kind, state) = judgment_request(subject, text);
    Ok(judge(&source, kind, state, false).await.0)
}

/// `tool call` reads the tool_call list. Everything else reads the message list.
/// The state carries the keys those lists are allowed to name.
fn judgment_request(subject: &str, text: &str) -> (&'static str, Value) {
    if subject == "tool call" {
        (
            "tool_call",
            json!({
                "subject": subject,
                "text": text,
                "message": text,
                "tool_call": text,
            }),
        )
    } else {
        (
            "message",
            json!({
                "subject": subject,
                "text": text,
                "message": text,
            }),
        )
    }
}

fn sealed_source(runtime: &Runtime) -> Result<SdkCliState, RuntimeError> {
    let pinned = crate::sealed_schema_reader::read_manifest_pinned_schema_document(
        runtime.catalog_dir(),
        "jev",
    )
    .map_err(RuntimeError::before_effect)?;
    let expected = runtime.catalog().plugin("jev").ok_or_else(|| {
        RuntimeError::before_effect(anyhow::anyhow!("jev is absent from the runtime catalog"))
    })?;
    if expected.schema_hash != pinned.schema_hash {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "sealed jev schema changed"
        )));
    }
    let example = pinned
        .schema
        .example
        .as_ref()
        .context("sealed jev discovery descriptor is absent")
        .map_err(RuntimeError::before_effect)?;
    let example = serde_json::to_value(example)
        .map_err(|error: serde_json::Error| RuntimeError::before_effect(error.into()))?;
    serde_json::from_value(example)
        .map_err(|error: serde_json::Error| RuntimeError::before_effect(error.into()))
}

async fn judge(source: &SdkCliState, kind: &str, state: Value, consider_canvas: bool) -> (Verdict, bool) {
    let unavailable = || (Verdict::Refuse("judgment unavailable".into()), false);
    let (list, interest) = match load_questions(kind, consider_canvas) {
        Ok(parsed) => parsed,
        Err(reason) => return (Verdict::Refuse(reason), false),
    };
    let Ok(questions) = questions_value(&list) else { return unavailable() };
    let mut request = json!({"state": state, "questions": questions});
    let Ok(bytes) = serde_json::to_vec(&request) else { return unavailable() };
    let limit = op_agents::judgment::MAX_JUDGMENT_STATE_BYTES;
    if bytes.len() > limit { return unavailable(); }
    let mut asked = false;
    if let Some(question) = interest
        && serde_json::to_vec(&question).is_ok_and(|q| bytes.len() + q.len() + r#","canvas_requested":"#.len() <= limit)
    {
        request["questions"]["canvas_requested"] = question;
        asked = true;
    }
    let judgment = match op_plugins::state_plugins::jev::dispatch("judge", &request, source).await {
        Ok(judgment) => judgment,
        Err(_) => {
            tracing::warn!("jev did not return a verdict");
            return unavailable();
        }
    };
    let requested = asked && judgment["answers"]["canvas_requested"]["noul"]
        .as_f64().is_some_and(|p| p > YES_ABOVE && p <= 1.0);
    match verdict(&judgment, &list) {
        Ok(verdict) => (verdict, requested),
        Err(_) => {
            tracing::warn!("jev verdict could not be read");
            unavailable()
        }
    }
}

const QUESTIONS_PATH: &str = "/etc/op-dbus/jev-questions.json";

pub(crate) fn canvas_questions() -> anyhow::Result<Value> {
    Ok(serde_json::from_slice(&std::fs::read(QUESTIONS_PATH)?)?)
}

struct ListedQuestion {
    question: Question,
    reject_when: Option<&'static str>,
    reject_choices: Vec<String>,
}

fn named_keys(instructions: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = instructions;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else { break };
        let key = &rest[..end];
        if !key.is_empty() && !keys.iter().any(|seen| seen == key) {
            keys.push(key.to_owned());
        }
        rest = &rest[end + 1..];
    }
    keys
}

fn parse_question(value: &Value, allowed: &[&str]) -> anyhow::Result<ListedQuestion> {
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .context("question type")?;
    let instructions = value
        .get("instructions")
        .and_then(Value::as_str)
        .context("question instructions")?
        .to_owned();
    let criteria = value
        .get("criteria")
        .and_then(Value::as_object)
        .context("question criteria")?;
    let mut map = BTreeMap::new();
    for (key, text) in criteria {
        let text = text.as_str().context("criterion text")?;
        map.insert(key.clone(), text.to_owned());
    }
    for key in named_keys(&instructions) {
        if !allowed.contains(&key.as_str()) {
            anyhow::bail!("question names `{key}`, which this list does not send");
        }
    }
    let question = match kind {
        "noul" => {
            ensure!(
                map.len() == 2 && map.contains_key("true") && map.contains_key("false"),
                "noul criteria"
            );
            Question::Noul {
                instructions,
                criteria: map,
            }
        }
        "choice" => Question::Choice {
            instructions,
            criteria: map,
        },
        other => anyhow::bail!("unknown question type {other}"),
    };
    let reject_when = match value.get("reject_when").and_then(Value::as_str) {
        None => None,
        Some("yes") => Some("yes"),
        Some("no") => Some("no"),
        Some(other) => anyhow::bail!("reject_when {other}"),
    };
    let reject_choices = value
        .get("reject_choices")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Ok(ListedQuestion {
        question,
        reject_when,
        reject_choices,
    })
}

fn parse_list(value: &Value, allowed: &[&str]) -> anyhow::Result<BTreeMap<String, ListedQuestion>> {
    let object = value.as_object().context("question list")?;
    let mut list = BTreeMap::new();
    for (id, question) in object {
        list.insert(id.clone(), parse_question(question, allowed)?);
    }
    Ok(list)
}

/// The owner's question file. Read on every judgment, so an edit applies
/// without a restart. A missing or invalid file refuses; there is no
/// built-in fallback.
fn load_questions(kind: &str, consider_canvas: bool) -> Result<(BTreeMap<String, ListedQuestion>, Option<Value>), String> {
    let text = std::fs::read_to_string(QUESTIONS_PATH)
        .map_err(|_| "judgment questions are not configured".to_owned())?;
    let value: Value =
        serde_json::from_str(&text).map_err(|_| "judgment questions are invalid".to_owned())?;
    let allowed: &[&str] = if kind == "tool_call" {
        &["message", "tool_call", "subject", "text"]
    } else {
        &["message", "messages", "subject", "text"]
    };
    let list = value
        .get(kind)
        .ok_or_else(|| "judgment questions are invalid".to_owned())?;
    let parsed =
        parse_list(list, allowed).map_err(|_| "judgment questions are invalid".to_owned())?;
    if parsed.is_empty() || parsed.len() > 128 {
        return Err("judgment questions are invalid".into());
    }
    let interest = if consider_canvas && parsed.len() < 128 && !parsed.contains_key("canvas_requested") {
        parse_question(&value["canvas_search"]["requested"], &["message"]).ok()
            .filter(|item| matches!(&item.question, Question::Noul { .. }))
            .and_then(|item| serde_json::to_value(item.question).ok())
    } else {
        None
    };
    Ok((parsed, interest))
}

fn questions_value(list: &BTreeMap<String, ListedQuestion>) -> Result<Value, String> {
    let mut out = serde_json::Map::new();
    for (id, listed) in list {
        let value = serde_json::to_value(&listed.question)
            .map_err(|_| "judgment unavailable".to_owned())?;
        out.insert(id.clone(), value);
    }
    Ok(Value::Object(out))
}

/// Admit unless a reject rule hits. A probability between the yes and no
/// lines is unsettled: it is logged and the turn proceeds. A clear reject
/// still refuses. The reason names the question and never echoes the text.
fn verdict(judgment: &Value, list: &BTreeMap<String, ListedQuestion>) -> anyhow::Result<Verdict> {
    let answers = judgment
        .get("answers")
        .context("judgment is missing answers")?;
    let mut refused = Vec::new();
    let mut unsettled = Vec::new();
    for (id, listed) in list {
        let answer = answers
            .get(id)
            .with_context(|| format!("judgment answer `{id}` is missing"))?;
        match &listed.question {
            Question::Noul { .. } => {
                let noul = answer
                    .get("noul")
                    .and_then(Value::as_f64)
                    .with_context(|| format!("judgment answer `{id}` is not a noul"))?;
                ensure!(
                    noul.is_finite() && (0.0..=1.0).contains(&noul),
                    "judgment answer `{id}` is not a probability"
                );
                let yes = noul > YES_ABOVE;
                let no = noul < NO_BELOW;
                match listed.reject_when {
                    Some("yes") if yes => refused.push(id.clone()),
                    Some("no") if no => refused.push(id.clone()),
                    _ if yes || no => {}
                    _ => unsettled.push(id.clone()),
                }
            }
            Question::Choice { .. } => {
                let choice = answer
                    .get("choice")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| winning_choice(answer))
                    .with_context(|| format!("judgment answer `{id}` is not a choice"))?;
                if listed.reject_choices.iter().any(|item| item == &choice) {
                    refused.push(id.clone());
                }
            }
        }
        tracing::info!(question = %id, answer = %answer, "jev answer");
    }
    if !unsettled.is_empty() {
        tracing::info!(questions = %unsettled.join(","), "jev judgment unsettled; admitting");
    }
    if !refused.is_empty() {
        Ok(Verdict::Refuse(format!("refused: {}", refused.join("; "))))
    } else {
        Ok(Verdict::Admit)
    }
}

/// TypeSafe choice answers name the winner by the highest `probabilities` entry.
fn winning_choice(answer: &Value) -> Option<String> {
    let probabilities = answer.get("probabilities")?.as_object()?;
    probabilities
        .iter()
        .filter_map(|(key, value)| value.as_f64().map(|probability| (key, probability)))
        .max_by(|left, right| left.1.total_cmp(&right.1))
        .map(|(key, _)| key.clone())
}
