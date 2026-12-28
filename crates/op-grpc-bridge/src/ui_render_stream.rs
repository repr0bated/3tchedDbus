//! The chat turn as one ordered UI render stream.
//!
//! A model writes prose and json-render spec lines in one text: a line that
//! is a JSON patch (`{"op":…,"path":…}`), or any line inside a ```` ```spec ````
//! fence, is a patch to the turn's canvas; everything else is prose. This is
//! the same split `@json-render/core`'s `createJsonRenderTransform` makes, done
//! here so the wire carries typed UI events (`text-delta`, `data-spec`) and the
//! browser renders patches as they land.
use serde_json::{Value, json};

const FENCE_OPEN: &str = "```spec";
const FENCE_CLOSE: &str = "```";

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RenderEvent {
    Text(String),
    Patch(Value),
}

/// Incremental splitter: feed text deltas in order, then `flush` at the end.
#[derive(Default)]
pub(crate) struct RenderCompiler {
    line: String,
    buffering: bool,
    in_fence: bool,
}

/// A spec-stream line: a JSON object with an `op` and a `path`.
pub(crate) fn parse_patch(line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let patch: Value = serde_json::from_str(trimmed).ok()?;
    let op = patch.get("op")?;
    let truthy = match op {
        Value::Null | Value::Bool(false) => false,
        Value::String(text) => !text.is_empty(),
        _ => true,
    };
    (truthy && patch.get("path").is_some()).then_some(patch)
}

impl RenderCompiler {
    pub(crate) fn feed(&mut self, delta: &str) -> Vec<RenderEvent> {
        let mut out = Vec::new();
        for ch in delta.chars() {
            if ch == '\n' {
                if self.buffering {
                    let line = std::mem::take(&mut self.line);
                    self.buffering = false;
                    self.complete_line(&line, &mut out);
                } else if !self.in_fence {
                    push_text(&mut out, "\n");
                }
            } else if self.line.is_empty() && !self.buffering {
                if self.in_fence || ch == '{' || ch == '`' {
                    self.buffering = true;
                    self.line.push(ch);
                } else {
                    let mut buf = [0u8; 4];
                    push_text(&mut out, ch.encode_utf8(&mut buf));
                }
            } else if self.buffering {
                self.line.push(ch);
            } else {
                let mut buf = [0u8; 4];
                push_text(&mut out, ch.encode_utf8(&mut buf));
            }
        }
        out
    }

    pub(crate) fn flush(&mut self) -> Vec<RenderEvent> {
        let mut out = Vec::new();
        if self.line.is_empty() {
            return out;
        }
        let line = std::mem::take(&mut self.line);
        self.buffering = false;
        let trimmed = line.trim();
        if self.in_fence {
            if let Some(patch) = parse_patch(trimmed).filter(|_| !trimmed.is_empty()) {
                out.push(RenderEvent::Patch(patch));
            }
            return out;
        }
        match parse_patch(trimmed) {
            Some(patch) if !trimmed.is_empty() => out.push(RenderEvent::Patch(patch)),
            _ => push_text(&mut out, &line),
        }
        out
    }

    fn complete_line(&mut self, line: &str, out: &mut Vec<RenderEvent>) {
        let trimmed = line.trim();
        if !self.in_fence && matches!(trimmed, FENCE_OPEN | "```json-render") {
            self.in_fence = true;
            return;
        }
        if self.in_fence && trimmed == FENCE_CLOSE {
            self.in_fence = false;
            return;
        }
        if self.in_fence {
            if !trimmed.is_empty() {
                out.push(RenderEvent::Patch(parse_patch(trimmed).unwrap_or(Value::Null)));
            }
            return;
        }
        if trimmed.is_empty() {
            push_text(out, "\n");
            return;
        }
        match parse_patch(trimmed) {
            Some(patch) => out.push(RenderEvent::Patch(patch)),
            None => {
                push_text(out, line);
                push_text(out, "\n");
            }
        }
    }
}

fn push_text(out: &mut Vec<RenderEvent>, text: &str) {
    if let Some(RenderEvent::Text(last)) = out.last_mut() {
        last.push_str(text);
    } else {
        out.push(RenderEvent::Text(text.to_owned()));
    }
}

/// The whole of one text, split: its prose and its patches in order.
pub(crate) fn split_all(text: &str) -> (String, Vec<Value>) {
    let mut compiler = RenderCompiler::default();
    let mut events = compiler.feed(text);
    events.extend(compiler.flush());
    let mut prose = String::new();
    let mut patches = Vec::new();
    for event in events {
        match event {
            RenderEvent::Text(text) => prose.push_str(&text),
            RenderEvent::Patch(patch) => patches.push(patch),
        }
    }
    (prose, patches)
}

/// Apply exactly the bounded json-render patch dialect sent to the browser.
pub(crate) fn spec_from_patches(patches: &[Value], current: Option<&Value>) -> anyhow::Result<Value> {
    // Only an explicit edit can inherit state or actions. A fresh drawing
    // starts empty, even when its generated IDs happen to match the old ones.
    let mut spec = match (current, patches.first()) {
        (Some(canvas), Some(first)) if first["op"] == "replace" && first["path"] == "/root" => {
            anyhow::ensure!(first["value"] == canvas["root"], "patch 1: replace /root must name the current root; add /root for a new view");
            canvas.clone()
        }
        _ => json!({ "root": "", "elements": {} }),
    };
    for (index, patch) in patches.iter().enumerate() {
        apply_patch(&mut spec, patch).map_err(|error| anyhow::anyhow!("patch {}: {error}", index + 1))?;
    }
    Ok(spec)
}

pub(crate) fn apply_patch(root: &mut Value, patch: &Value) -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    let op = patch["op"].as_str().context("missing op")?;
    let path = patch["path"].as_str().context("missing path")?;
    ensure!(matches!(op, "add" | "replace" | "remove"), "unsupported op {op} at {path}");
    ensure!(path == "/root" || path == "/state" || path.starts_with("/state/") || path.starts_with("/elements/"), "invalid canvas path {path}");
    ensure!(path.len() <= 512 && path.matches('/').count() <= 32, "path too deep or long");
    ensure!(op == "remove" || patch.get("value").is_some(), "missing value at {path}");
    let value = patch["value"].clone();
    let segments: Vec<String> = path
        .split('/')
        .skip(1)
        .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
        .collect();
    ensure!(segments.iter().all(|s| !matches!(s.as_str(), "" | "__proto__" | "prototype" | "constructor")), "invalid path {path}");
    let (last, parents) = segments.split_last().context("empty patch path")?;
    let mut node = root;
    for segment in parents {
        node = match node {
            Value::Object(map) => {
                if op == "add" {
                    map.entry(segment.clone()).or_insert_with(|| json!({}))
                } else {
                    map.get_mut(segment).with_context(|| format!("missing parent in {path}"))?
                }
            }
            Value::Array(items) => items.get_mut(segment.parse::<usize>()?).with_context(|| format!("invalid index in {path}"))?,
            _ => anyhow::bail!("not a container at {path}"),
        };
    }
    match node {
        Value::Object(map) => {
            ensure!(op == "add" || map.contains_key(last), "missing target {path}");
            if op == "remove" { map.remove(last); } else { map.insert(last.clone(), value); }
        }
        Value::Array(items) if op == "add" && last == "-" => items.push(value),
        Value::Array(items) => {
            let index = last.parse::<usize>()?;
            ensure!(index < items.len() || (op == "add" && index == items.len()), "index out of range at {path}");
            match op {
                "add" => items.insert(index, value),
                "replace" => items[index] = value,
                _ => { items.remove(index); }
            }
        }
        _ => anyhow::bail!("not a container at {path}"),
    }
    Ok(())
}

/// Component types a spec uses.
pub(crate) fn component_types(spec: &Value) -> std::collections::BTreeSet<String> {
    spec["elements"]
        .as_object()
        .into_iter()
        .flat_map(|elements| elements.values())
        .filter_map(|element| element["type"].as_str().map(str::to_owned))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prose_and_patches_split_across_deltas() {
        let mut compiler = RenderCompiler::default();
        let mut events = Vec::new();
        for delta in [
            "Here is",
            " a card:\n{\"op\":\"add\",\"pa",
            "th\":\"/root\",\"value\":\"c\"}\nDone",
        ] {
            events.extend(compiler.feed(delta));
        }
        events.extend(compiler.flush());
        let prose: String = events
            .iter()
            .filter_map(|e| match e {
                RenderEvent::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(prose, "Here is a card:\nDone");
        assert!(events.contains(&RenderEvent::Patch(
            json!({"op":"add","path":"/root","value":"c"})
        )));
    }

    #[test]
    fn fenced_spec_builds_a_canvas() {
        let text = "Look:\n```spec\n{\"op\":\"add\",\"path\":\"/root\",\"value\":\"a\"}\n{\"op\":\"add\",\"path\":\"/elements/a\",\"value\":{\"type\":\"Card\",\"props\":{},\"children\":[]}}\n```\nok";
        let (prose, patches) = split_all(text);
        assert_eq!(prose, "Look:\nok");
        let spec = spec_from_patches(&patches, None).unwrap();
        assert_eq!(spec["root"], "a");
        assert_eq!(
            component_types(&spec).into_iter().collect::<Vec<_>>(),
            vec!["Card".to_owned()]
        );
    }

    #[test]
    fn a_brace_that_is_not_a_patch_stays_prose() {
        let (prose, patches) = split_all("{not json}\nok");
        assert_eq!(prose, "{not json}\nok");
        assert!(patches.is_empty());
    }
}
