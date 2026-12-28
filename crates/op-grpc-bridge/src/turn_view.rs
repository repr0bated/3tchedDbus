//! A preview is a prefix of chat's drawing, never a layout built from tool results.
//! Publish only connected, sealed subtrees. Never run a partially received action.
use crate::chat_stream::TurnGuard;
use crate::ui_render_stream::{RenderCompiler, RenderEvent};
use op_plugins::state_plugins::json_render::chat_canvas::ChatCanvasValidator;
use serde_json::{Value, json};

pub(crate) struct Preview {
    pub validator: ChatCanvasValidator,
    compiler: RenderCompiler,
    draft: Value,
    shown: Value,
}

impl Preview {
    pub fn new(validator: ChatCanvasValidator) -> Self {
        Self {
            validator,
            compiler: RenderCompiler::default(),
            draft: json!({"elements": {}}),
            shown: Value::Null,
        }
    }

    pub fn feed(&mut self, delta: &str, live: &TurnGuard) {
        let mut changed = false;
        for event in self.compiler.feed(delta) {
            let RenderEvent::Patch(patch) = event else { continue };
            if crate::ui_render_stream::apply_patch(&mut self.draft, &patch).is_err() {
                return;
            }
            changed = true;
        }
        if !changed { return; }
        let Some((mut next, order)) = self.connected() else { return };
        if self.validator.normalize(&mut next).is_err() || self.validator.validate(&next).is_err() {
            return;
        }
        let send = |path: &str, value: &Value| live.push(json!({
            "type":"data-spec", "data":{"type":"patch", "patch":{"op":"add", "path":path, "value":value}}
        }));
        if next["state"] != self.shown["state"] { send("/state", &next["state"]); }
        // Each SDK part can paint separately, or be the last one that fits.
        // Install descendants before exposing them through a parent or root.
        for id in order.into_iter().rev() {
            let element = &next["elements"][id];
            if self.shown["elements"][id] != *element {
                send(&format!("/elements/{id}"), element);
            }
        }
        if next["root"] != self.shown["root"] { send("/root", &next["root"]); }
        self.shown = next;
    }

    fn connected(&self) -> Option<(Value, Vec<&str>)> {
        let root = self.draft["root"].as_str()?;
        let elements = self.draft["elements"].as_object()?;
        if elements.len() as u64 > self.validator.profile().max_elements { return None; }
        let mut visible = serde_json::Map::new();
        let mut order = Vec::with_capacity(elements.len());
        let mut pending = vec![root];
        while let Some(id) = pending.pop() {
            if visible.contains_key(id) { return None; }
            let source = elements.get(id)?;
            let mut element = source.as_object()?.clone();
            element.remove("on");
            if let Some(children) = source.get("children") {
                // Stop at the first missing sibling so already painted rows never reorder.
                let mut ready = Vec::new();
                for child in children.as_array()? {
                    let child = child.as_str()?;
                    if !elements.contains_key(child) { break; }
                    pending.push(child);
                    ready.push(json!(child));
                }
                element.insert("children".into(), Value::Array(ready));
            }
            order.push(id);
            visible.insert(id.to_owned(), Value::Object(element));
        }
        let mut preview = json!({"root": root, "elements": visible});
        if let Some(state) = self.draft.get("state") {
            preview["state"] = state.clone();
        }
        Some((preview, order))
    }
}
