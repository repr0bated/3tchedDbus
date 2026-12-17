//! A chat turn's canvas, built by the bridge from the calls the tracker ran
//! for the turn (`chat_stream::record_call`).
//!
//! Every tracked call is drawn as a card with its tool, operation id, outcome
//! and terminal ledger hash, and its result as a table. A canvas the model drew
//! (its ```spec fence) is drawn above them only when the turn made a tracked
//! call: the canvas never stands on anything the tracker did not record. A
//! drawing with no tracked call becomes a notice that nothing was drawn. The
//! canvas is checked with the sealed chat canvas rules before it is returned.
use op_plugins::state_plugins::json_render::chat_canvas::ChatCanvasValidator;
use serde_json::{Map, Value, json};

use crate::chat_stream::TurnCall;

/// Rows one table shows; the caption says how many were left out.
const MAX_ROWS: usize = 50;
/// Columns one table shows for a list of records.
const MAX_COLUMNS: usize = 8;
/// Characters one cell shows.
const MAX_CELL_CHARS: usize = 200;
/// Element id prefix of the bridge's own elements. A model drawing that uses
/// it is not merged.
const PREFIX: &str = "tracked-";

/// The turn's canvas from its answer and its tracked calls. `None` when the
/// turn made no tracked call and drew nothing.
pub(crate) fn build(
    answer: &str,
    calls: &[TurnCall],
    validator: Option<&ChatCanvasValidator>,
) -> Option<Value> {
    let drawn = crate::chat_components::turn_spec(answer);
    if calls.is_empty() {
        return drawn.map(|_| untracked_notice());
    }
    let admitted = |spec: &Value| validator.is_none_or(|validator| validator.validate(spec).is_ok());
    // A drawing is merged only after the sealed canvas rules admit it.
    let drawn = drawn.filter(|spec| {
        mergeable(spec) && validator.is_some_and(|validator| validator.validate(spec).is_ok())
    });
    let full = canvas(drawn.as_ref(), calls, true);
    if admitted(&full) {
        return Some(full);
    }
    let tracked = canvas(None, calls, true);
    if admitted(&tracked) {
        return Some(tracked);
    }
    // Results that break a limit: the calls themselves are still drawn.
    let bare = canvas(None, calls, false);
    admitted(&bare).then_some(bare)
}

/// A model drawing whose ids do not collide with the bridge's own.
fn mergeable(spec: &Value) -> bool {
    spec["root"].as_str().is_some()
        && spec["elements"]
            .as_object()
            .is_some_and(|elements| elements.keys().all(|id| !id.starts_with(PREFIX)))
}

fn canvas(drawn: Option<&Value>, calls: &[TurnCall], results: bool) -> Value {
    let mut elements = Map::new();
    let mut children = Vec::new();
    if let Some(drawn) = drawn {
        if let (Some(root), Some(drawn)) = (drawn["root"].as_str(), drawn["elements"].as_object()) {
            elements.extend(drawn.clone());
            children.push(json!(root));
        }
    }
    let mut cards = Vec::new();
    for (index, call) in calls.iter().enumerate() {
        let id = format!("{PREFIX}call-{index}");
        let mut call_children = Vec::new();
        if results {
            let table = format!("{id}-result");
            elements.insert(table.clone(), result_table(&call.result));
            call_children.push(json!(table));
        }
        let record = &call.record;
        let hash: String = record.event_hash.chars().take(16).collect();
        elements.insert(
            id.clone(),
            element(
                "Card",
                json!({
                    "title": record.tool,
                    "description": format!(
                        "operation {} · {} · ledger {hash}",
                        record.operation_id, record.outcome
                    ),
                    "maxWidth": "full",
                    "centered": null,
                    "className": null,
                }),
                call_children,
            ),
        );
        cards.push(json!(id));
    }
    let list = format!("{PREFIX}calls");
    let count = calls.len();
    elements.insert(
        list.clone(),
        element(
            "Card",
            json!({
                "title": "Tracked calls",
                "description": format!(
                    "{count} call{} the tracker ran for this turn. Everything above stands on these results.",
                    if count == 1 { "" } else { "s" }
                ),
                "maxWidth": "full",
                "centered": null,
                "className": null,
            }),
            cards,
        ),
    );
    children.push(json!(list));
    let root = format!("{PREFIX}turn");
    elements.insert(
        root.clone(),
        element(
            "Stack",
            json!({
                "direction": "vertical",
                "gap": "md",
                "align": null,
                "justify": null,
                "className": null,
            }),
            children,
        ),
    );
    json!({ "root": root, "elements": elements })
}

/// The canvas of a turn that drew without a tracked call.
fn untracked_notice() -> Value {
    let root = format!("{PREFIX}untracked");
    let mut elements = Map::new();
    elements.insert(
        root.clone(),
        element(
            "Card",
            json!({
                "title": "Nothing was drawn",
                "description": "This turn made no tracked call, so the tracker recorded nothing to draw from. Ask again so the answer is built from tracked calls.",
                "maxWidth": "full",
                "centered": null,
                "className": null,
            }),
            Vec::new(),
        ),
    );
    json!({ "root": root, "elements": elements })
}

fn element(kind: &str, props: Value, children: Vec<Value>) -> Value {
    json!({ "type": kind, "props": props, "children": children })
}

/// A call's result as a `Table`: a list of records by their fields, an
/// object by field and value, anything else as one cell.
fn result_table(result: &Value) -> Value {
    let (columns, rows, total) = match result {
        Value::Array(items) if !items.is_empty() && items.iter().all(Value::is_object) => {
            let mut columns: Vec<String> = Vec::new();
            for item in items {
                for key in item.as_object().into_iter().flat_map(Map::keys) {
                    if columns.len() < MAX_COLUMNS && !columns.contains(key) {
                        columns.push(key.clone());
                    }
                }
            }
            let rows = items
                .iter()
                .take(MAX_ROWS)
                .map(|item| columns.iter().map(|column| cell(&item[column])).collect())
                .collect();
            (columns, rows, items.len())
        }
        Value::Array(items) => (
            vec!["Item".to_owned()],
            items.iter().take(MAX_ROWS).map(|item| vec![cell(item)]).collect(),
            items.len(),
        ),
        Value::Object(fields) => (
            vec!["Field".to_owned(), "Value".to_owned()],
            fields
                .iter()
                .take(MAX_ROWS)
                .map(|(key, value)| vec![key.clone(), cell(value)])
                .collect(),
            fields.len(),
        ),
        other => (vec!["Result".to_owned()], vec![vec![cell(other)]], 1),
    };
    let caption = (total > MAX_ROWS).then(|| format!("First {MAX_ROWS} of {total}"));
    element(
        "Table",
        json!({ "columns": columns, "rows": rows, "caption": caption }),
        Vec::new(),
    )
}

fn cell(value: &Value) -> String {
    let text = match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(_) | Value::Number(_) => value.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    if text.chars().count() <= MAX_CELL_CHARS {
        text
    } else {
        let mut short: String = text.chars().take(MAX_CELL_CHARS).collect();
        short.push('…');
        short
    }
}

/// A canvas as the JSON Patch lines the browser builds a spec from.
pub(crate) fn patches(spec: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(root) = spec.get("root") {
        out.push(json!({ "op": "add", "path": "/root", "value": root }));
    }
    for (id, element) in spec["elements"].as_object().into_iter().flatten() {
        out.push(json!({
            "op": "add",
            "path": format!("/elements/{}", id.replace('~', "~0").replace('/', "~1")),
            "value": element,
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use op_plugins::state_plugins::chat_sdk::TrackedCall;
    use op_plugins::state_plugins::json_render::chat_canvas::ChatCanvasProfile;

    fn call(tool: &str, result: Value) -> TurnCall {
        TurnCall {
            record: TrackedCall {
                operation_id: "0b7c5b58-7a0e-4f55-9d1f-7c4c9a0f3e11".into(),
                tool: tool.into(),
                outcome: "completed".into(),
                event_hash: "ab".repeat(32),
            },
            result,
        }
    }

    fn validator() -> ChatCanvasValidator {
        ChatCanvasValidator::new(ChatCanvasProfile::default()).unwrap()
    }

    const DRAWN: &str = "Here it is.\n```spec\n\
{\"op\":\"add\",\"path\":\"/root\",\"value\":\"main\"}\n\
{\"op\":\"add\",\"path\":\"/elements/main\",\"value\":{\"type\":\"Heading\",\"props\":{\"text\":\"Desktop\",\"level\":\"h2\"},\"children\":[]}}\n\
```\n";

    #[test]
    fn no_tracked_call_and_no_drawing_is_text_only() {
        assert!(build("Hello.", &[], Some(&validator())).is_none());
    }

    #[test]
    fn a_drawing_without_a_tracked_call_is_not_drawn() {
        let view = build(DRAWN, &[], Some(&validator())).unwrap();
        assert!(view["elements"].get("main").is_none());
        assert_eq!(view["elements"]["tracked-untracked"]["props"]["title"], "Nothing was drawn");
        validator().validate(&view).unwrap();
    }

    #[test]
    fn tracked_results_are_drawn_with_the_drawing_above() {
        let calls = [
            call("incus.list", json!([{"name": "Gnoppix", "status": "Running"}, {"name": "jeremy", "status": "Running"}])),
            call("incus.info", json!({"name": "Gnoppix", "processes": 41})),
        ];
        let view = build(DRAWN, &calls, Some(&validator())).unwrap();
        validator().validate(&view).unwrap();
        let root = &view["elements"]["tracked-turn"];
        assert_eq!(root["children"], json!(["main", "tracked-calls"]));
        let list = &view["elements"]["tracked-call-0-result"]["props"];
        assert_eq!(list["columns"], json!(["name", "status"]));
        assert_eq!(list["rows"][0], json!(["Gnoppix", "Running"]));
        let info = &view["elements"]["tracked-call-1-result"]["props"];
        assert_eq!(info["rows"], json!([["name", "Gnoppix"], ["processes", "41"]]));
        assert_eq!(view["elements"]["tracked-call-1"]["props"]["title"], "incus.info");
    }

    #[test]
    fn a_drawing_outside_the_catalog_leaves_only_the_tracked_calls() {
        let drawn = DRAWN.replace("Heading", "XfceDesktop");
        let view = build(&drawn, &[call("incus.info", json!({"ok": true}))], Some(&validator())).unwrap();
        assert!(view["elements"].get("main").is_none());
        assert_eq!(view["elements"]["tracked-turn"]["children"], json!(["tracked-calls"]));
        validator().validate(&view).unwrap();
    }

    #[test]
    fn long_lists_and_cells_are_bounded() {
        let items: Vec<Value> = (0..80).map(|n| json!({"n": n, "s": "x".repeat(500)})).collect();
        let view = build("", &[call("fs.list", Value::Array(items))], Some(&validator())).unwrap();
        let table = &view["elements"]["tracked-call-0-result"]["props"];
        assert_eq!(table["rows"].as_array().unwrap().len(), MAX_ROWS);
        assert_eq!(table["caption"], "First 50 of 80");
        assert!(table["rows"][0][1].as_str().unwrap().ends_with('…'));
    }

    #[test]
    fn patches_rebuild_the_canvas() {
        let view = build("", &[call("incus.info", json!({"ok": true}))], None).unwrap();
        let rebuilt = crate::ui_render_stream::spec_from_patches(&patches(&view)).unwrap();
        assert_eq!(rebuilt, view);
    }
}
