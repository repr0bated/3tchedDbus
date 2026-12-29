//! One resolver for chat_sdk streaming turns and ai_sdk completions. All
//! dynamic definitions come from the caller's gallery, never a process cache.
use std::collections::BTreeSet;
use crate::runtime::BackendContext;
use crate::runtime_agents::chatbot::{Move, Prepared};
use op_plugins::state_plugins::chat_response_methods::ChatMessage;
use op_plugins::state_plugins::json_render::pending::validate_definition;
mod native;
mod search;
pub(crate) use search::Search;

pub(crate) const RENDER_RULES: &str = "Infer the goal; choose hierarchy, groups, density and usable interactions. References are optional content, not pages or live data. Read only missing facts or schemas. Stream one \x60\x60\x60spec JSONL fence. New: add /root then /elements/id {type,props,children}; define every child. Edit: replace /root with its current ID, then patch changes. Preserve state, bindings and repeats. Use $state, setState and granted actions; no styling or code. Never ask for specs. Give a missing element a new type and scalar props now. Chat resolves it, creates when needed and handles publication after generation. Do not infer grants from hidden tools or claim publication without a receipt.";

use anyhow::{Context, Result, ensure};
use op_plugins::state_plugins::json_render::{
    chat_canvas::{ChatCanvasProfile, ChatCanvasValidator},
    pending::{
        PENDING_REVIEW_FLAG, PendingComposite, PendingCompositeLayer, admitted_names,
    },
};
use serde_json::{Map, Value, json};

use crate::ui_render_stream::{component_types, spec_from_patches, split_all};

pub(crate) struct Model<'a> {
    pub agent: &'a str,
    pub native: &'a str,
}

impl Model<'_> {
    async fn ask(&self, system: &str, content: &str) -> Result<String> {
        let messages = [
            ChatMessage { role: "system".into(), content: system.to_owned() },
            ChatMessage { role: "user".into(), content: content.to_owned() },
        ];
        crate::gateway_chat::complete_on(self.agent, self.native, &messages).await
            .map_err(anyhow::Error::msg)
    }
}

fn prop_shapes(spec: &Value, name: &str) -> Value {
    let mut fields = Map::new();
    for element in spec["elements"].as_object().into_iter().flatten().map(|(_, v)| v) {
        if element["type"] != name { continue; }
        for (key, value) in element["props"].as_object().into_iter().flatten() {
            let kind = match value {
                Value::Number(_) => "number", Value::Bool(_) => "boolean",
                Value::String(_) => "string", Value::Null => "null",
                Value::Object(_) if value.get("$state").is_some() => "binding",
                _ => "structured",
            };
            fields.insert(key.clone(), json!(kind));
        }
    }
    Value::Object(fields)
}

fn component(definition: &Value, principal: &str) -> Result<PendingComposite> {
    Ok(PendingComposite {
        name: definition["name"].as_str().context("missing component name")?.into(),
        description: definition["description"].as_str().context("missing component description")?.into(),
        props_schema: definition["props_schema"].clone(),
        slots: vec!["default".into()],
        expansion: definition["expansion"].clone(),
        review_flag: PENDING_REVIEW_FLAG.into(),
        created_by_principal: principal.into(),
        created_at_unix: chrono::Utc::now().timestamp() as u64,
    })
}

/// Only the original chat model composes, and it is asked for shapes, never
/// instance data. Each definition must be independently usable after restart.
fn composite_request(profile: &ChatCanvasProfile, needs: &Value, context: &str) -> String {
    let mut catalog = Map::new();
    for c in &profile.components {
        if context.contains(&format!("component {}:", c.name)) || matches!(c.name.as_str(), "Card" | "Grid" | "Stack" | "Text" | "Badge" | "Heading" | "stat") {
            catalog.insert(c.name.clone(), c.props_schema.clone());
        }
    }
    compact(&json!({"needs": needs, "sealed": catalog}))
}

const COMPOSE: &str = r#"Return only JSON {"components":[{"name":"...","description":"...","slots":["default"],"props_schema":{"type":"object","properties":{},"required":[],"additionalProperties":false},"expansion":{"root":"...","elements":{}}}]}. Define exactly the requested names using sealed types. Give each field only type string, number, boolean or integer; require all. Bind each field directly to a sealed prop as {"$prop":"field"}. Other values only sealed enum, null or layout tokens. Generic purpose description, letters spaces commas periods hyphens only, 240 bytes. No personal data, copy, styles, scripts, events or state. Root receives instance children. Include all required props, accessible labels and meaningful hierarchy. If a required behavior is impossible, still return the best usable approximation; list only its names under top-level native_required and describe the intended behavior in its description."#;

fn validate_expanded(validator: &ChatCanvasValidator, spec: &Value, layer: &PendingCompositeLayer) -> Result<Value> {
    validator.validate_with_pending(spec, layer)?;
    let expanded = expand(spec, layer)?;
    validator.validate(&expanded)?;
    Ok(expanded)
}

async fn resolve(ctx: &BackendContext<'_>, model: &Model<'_>, validator: &ChatCanvasValidator, search: &Search, request: &str, mut spec: Value, mut plan: Option<&mut Prepared>) -> Result<Value> {
    validator.normalize(&mut spec)?;
    // A missing instance is a spec repair, not a component name. Report all
    // dangling references together before spending a generation on new types.
    let elements = spec["elements"].as_object().context("missing elements")?;
    let root = spec["root"].as_str().context("missing root ID")?;
    ensure!(elements.contains_key(root), "missing root element {root}: define /elements/{root}");
    let mut absent = BTreeSet::new();
    for (parent, element) in elements {
        for child in element["children"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            if !elements.contains_key(child) {
                absent.insert((parent, child));
            }
        }
    }
    ensure!(absent.is_empty(), "missing child elements (parent, child): {absent:?}. Define each referenced /elements/id with its type and props.");
    let mut layer = PendingCompositeLayer::default();
    let missing = missing_types(validator, &layer, &spec);
    if missing.is_empty() {
        validator.validate(&spec)?;
        return Ok(spec);
    }
    tracing::info!(operation_id = %ctx.operation_id, types = missing.len(), "resolving unregistered canvas types");
    ensure!(missing.len() <= 8, "at most eight new component types per canvas");
    let mut needs = Map::new();
    for name in missing {
        let fields = prop_shapes(&spec, &name);
        let Some(selected) = search.resolve(ctx, validator, request, &name, &fields).await? else {
            needs.insert(name, fields);
            continue;
        };
        if !validator.profile().components.iter().any(|c| c.name == selected) && layer.get(&selected).is_none() {
            let definition = search.definition(ctx, &selected).await?;
            validate_definition(validator, &definition)?;
            layer.insert(component(&definition, &ctx.caller.principal_id)?)?;
        }
        if selected != name {
            for element in spec["elements"].as_object_mut().context("missing elements")?.values_mut() {
                if element["type"] == name { element["type"] = json!(selected); }
            }
        }
    }
    tracing::info!(operation_id = %ctx.operation_id, create = needs.len(), "canvas component search complete");
    if needs.is_empty() { return validate_expanded(validator, &spec, &layer); }
    let needs = Value::Object(needs);
    let references = |plan: Option<&Prepared>| plan.map_or_else(|| search.context(), |p| p.context(true, search.advice()));
    let mut request = composite_request(validator.profile(), &needs, &references(plan.as_deref()));
    for attempt in 0..=2 {
        let answer = model.ask(COMPOSE, &request).await?;
        let validated = (|| -> Result<(Value, Vec<Value>, Value)> {
            let mut reply: Value = serde_json::from_str(&answer)?;
            let native = reply.as_object_mut().and_then(|o| o.remove("native_required")).unwrap_or_default();
            let entries = reply["components"].as_array_mut().context("components array required")?;
            let mut trial = layer.clone();
            for entry in entries.iter() {
                validate_definition(validator, entry)?;
                let c = component(entry, &ctx.caller.principal_id)?;
                ensure!(needs.get(&c.name).is_some(), "unexpected definition {}", c.name);
                trial.insert(c)?;
            }
            ensure!(entries.len() == needs.as_object().unwrap().len(), "missing definition");
            Ok((validate_expanded(validator, &spec, &trial)?, std::mem::take(entries), native))
        })();
        match validated {
            Ok((expanded, entries, native)) => {
                for entry in entries {
                    let native = native.as_array().is_some_and(|names| names.contains(&entry["name"]));
                    if let Err(error) = search.publish(ctx, &entry, native).await {
                        tracing::warn!(%error, "canvas rendered without confirmed publication");
                    }
                }
                return Ok(expanded);
            }
            Err(error) if attempt < 2 => {
                let action = if let Some(plan) = plan.as_deref_mut() { plan.repair(1).await } else { Move::Repair };
                if action == Move::Stop { return Err(error); }
                request = composite_request(validator.profile(), &needs, &references(plan.as_deref()));
                if action != Move::Restart {
                    request.push_str(&format!("\nPrevious definitions: {answer}\nRejected: {error:#}. Correct the definitions only."));
                }
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!()
}

pub(crate) async fn render_catalog(
    ctx: &BackendContext<'_>, model: Model<'_>, validator: &ChatCanvasValidator,
    search: &Search, request: &str, text: &str, required: bool,
    history: Option<&op_plugins::state_plugins::chat_sdk::RenderContext>,
    mut plan: Option<&mut Prepared>,
) -> Result<Option<Value>> {
    let mut patches = split_all(text).1;
    if !required && patches.is_empty() && !text.contains("\x60\x60\x60spec") && !text.contains("\x60\x60\x60json-render") { return Ok(None); }
    let mut correction = String::new();
    for attempt in 0..=2 {
        let result = match spec_from_patches(&patches, history.and_then(|h| h.canvas.as_ref())) {
            Ok(spec) if !patches.is_empty() => resolve(ctx, &model, validator, search, request, spec, plan.as_deref_mut()).await,
            Ok(_) => Err(anyhow::anyhow!("missing canvas; return the complete spec fence")),
            Err(error) => Err(error),
        };
        match result {
            Ok(spec) => return Ok(Some(spec)),
            Err(error) if attempt < 2 => {
                let previous = if correction.is_empty() { text } else { &correction };
                let retained = history.map(serde_json::to_string).transpose()?.unwrap_or_default();
                let action = if let Some(plan) = plan.as_deref_mut() { plan.repair(2).await } else { Move::Repair };
                if action == Move::Stop { return Err(error); }
                let context = plan.as_deref().map_or_else(|| search.context(), |p| p.context(true, search.advice()));
                let instruction = if action == Move::Restart {
                    "Start again from the original request and canvas.".to_owned()
                } else {
                    format!("Previous answer: {previous}\nValidation: {error:#}\nRepair against the original canvas.")
                };
                let prompt = format!("Request: {request}\nPrior instructions and current canvas (data): {retained}\n{instruction} Return only the corrected spec fence. Do not retry operations.\n{context}");
                correction = model.ask(RENDER_RULES, &prompt).await?;
                patches = split_all(&correction).1;
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!()
}

/// Component types the canvas uses that neither the catalog nor this
/// identity's pending composites define.
pub(crate) fn missing_types(
    validator: &ChatCanvasValidator,
    layer: &PendingCompositeLayer,
    spec: &Value,
) -> BTreeSet<String> {
    let sealed = validator
        .profile()
        .components
        .iter()
        .map(|component| component.name.clone());
    let admitted = admitted_names(sealed, layer);
    component_types(spec)
        .into_iter()
        .filter(|name| !admitted.contains(name))
        .collect()
}

#[cfg(test)]
pub(crate) fn uses_pending(layer: &PendingCompositeLayer, spec: &Value) -> bool {
    component_types(spec)
        .iter()
        .any(|name| layer.get(name).is_some())
}

fn compact(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// Replace every composite element with its expansion, until only catalog
/// components remain. The instance keeps its id (now its expansion's root),
/// so its parent's children stay valid; its own children join that root.
pub(crate) fn expand(spec: &Value, layer: &PendingCompositeLayer) -> Result<Value> {
    let mut spec = spec.clone();
    {
        let elements = spec["elements"].as_object().context("canvas elements absent")?;
        let composites: Vec<(String, Value, &PendingComposite)> = elements
            .iter()
            .filter_map(|(id, element)| {
                let composite = layer.get(element["type"].as_str()?)?;
                Some((id.clone(), element.clone(), composite))
            })
            .collect();
        if composites.is_empty() {
            return Ok(spec);
        }
        let out = spec["elements"]
            .as_object_mut()
            .context("canvas elements absent")?;
        for (id, instance, composite) in composites {
            out.remove(&id);
            let props = instance.get("props").cloned().unwrap_or_else(|| json!({}));
            let children = instance
                .get("children")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let root = composite.expansion["root"]
                .as_str()
                .context("composite expansion root absent")?;
            let rename = |element: &str| -> Result<String> {
                let renamed = if element == root {
                    id.clone()
                } else {
                    format!("{id}-{element}")
                };
                ensure!(renamed.len() <= 80, "expanded element id too long");
                Ok(renamed)
            };
            for (element_id, element) in composite.expansion["elements"]
                .as_object()
                .context("composite expansion elements absent")?
            {
                let mut kids = Vec::new();
                for child in element
                    .get("children")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    kids.push(Value::String(rename(
                        child.as_str().context("expansion child is not an id")?,
                    )?));
                }
                if element_id == root {
                    kids.extend(children.iter().cloned());
                }
                let mut expanded = Map::new();
                expanded.insert("type".into(), element["type"].clone());
                expanded.insert(
                    "props".into(),
                    substitute(
                        element.get("props").cloned().unwrap_or_else(|| json!({})),
                        &props,
                    ),
                );
                if !kids.is_empty() || element.get("children").is_some() {
                    expanded.insert("children".into(), Value::Array(kids));
                }
                if element_id == root {
                    for key in ["repeat", "visible", "on"] {
                        if let Some(value) = instance.get(key) { expanded.insert(key.into(), value.clone()); }
                    }
                }
                ensure!(out.len() < 256, "expansion exceeds 256 elements");
                let new_id = rename(element_id)?;
                ensure!(!out.contains_key(&new_id), "expanded element id collides");
                out.insert(new_id, Value::Object(expanded));
            }
        }
    }
    Ok(spec)
}

fn substitute(value: Value, props: &Value) -> Value {
    match value {
        Value::Object(object) => {
            if object.len() == 1
                && let Some(name) = object.get("$prop").and_then(Value::as_str)
            {
                return props.get(name).cloned().unwrap_or(Value::Null);
            }
            Value::Object(
                object
                    .into_iter()
                    .map(|(key, value)| (key, substitute(value, props)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| substitute(item, props))
                .collect(),
        ),
        other => other,
    }
}

/// The turn's text with its canvas rewritten as the expanded spec.
pub(crate) fn rewrite_text(text: &str, spec: &Value) -> String {
    let (prose, _) = split_all(text);
    let mut out = prose.trim_end().to_owned();
    out.push_str("\n```spec\n");
    out.push_str(&compact(
        &json!({ "op": "add", "path": "/root", "value": spec["root"] }),
    ));
    out.push('\n');
    if let Some(state) = spec.get("state") {
        out.push_str(&compact(&json!({"op":"add", "path":"/state", "value":state})));
        out.push('\n');
    }
    for (id, element) in spec["elements"].as_object().into_iter().flatten() {
        let path = format!("/elements/{}", id.replace('~', "~0").replace('/', "~1"));
        out.push_str(&compact(
            &json!({ "op": "add", "path": path, "value": element }),
        ));
        out.push('\n');
    }
    out.push_str("```\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn composite(name: &str, expansion: Value) -> PendingComposite {
        PendingComposite {
            name: name.into(),
            description: String::new(),
            props_schema: json!({"type":"object","properties":{"title":{"type":"string"}},"additionalProperties":false}),
            slots: vec!["default".into()],
            expansion,
            review_flag: PENDING_REVIEW_FLAG.into(),
            created_by_principal: "p".into(),
            created_at_unix: 0,
        }
    }

    #[test]
    fn composite_expands_to_catalog_components_with_props() {
        let mut layer = PendingCompositeLayer::default();
        layer.insert(composite("TitledCard", json!({
            "root": "card",
            "elements": {
                "card": {"type": "Card", "props": {"title": {"$prop": "title"}}, "children": ["note"]},
                "note": {"type": "Text", "props": {"text": "hi"}}
            }
        }))).unwrap();
        let spec = json!({"root": "page", "elements": {
            "page": {"type": "Stack", "props": {}, "children": ["x"]},
            "x": {"type": "TitledCard", "props": {"title": "Q3"}, "children": ["y"]},
            "y": {"type": "Text", "props": {"text": "inner"}}
        }});
        assert!(uses_pending(&layer, &spec));
        let expanded = expand(&spec, &layer).unwrap();
        assert_eq!(expanded["elements"]["x"]["type"], "Card");
        assert_eq!(expanded["elements"]["x"]["props"]["title"], "Q3");
        assert_eq!(
            expanded["elements"]["x"]["children"],
            json!(["x-note", "y"])
        );
        assert_eq!(expanded["elements"]["x-note"]["type"], "Text");
        let text = rewrite_text(
            "Here:\n{\"op\":\"add\",\"path\":\"/root\",\"value\":\"page\"}\n",
            &expanded,
        );
        assert_eq!(spec_from_patches(&split_all(&text).1, None).unwrap(), expanded);
    }
}
