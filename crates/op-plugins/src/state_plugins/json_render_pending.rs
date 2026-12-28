//! Data-only definitions for gallery candidates, published versions and
//! same-turn composition. Review and identity belong to the owning record,
//! never to the reusable definition or its expansion.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const PENDING_REVIEW_FLAG: &str = "pending-review";

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PendingComposite {
    pub name: String,
    pub description: String,
    pub props_schema: Value,
    pub slots: Vec<String>,
    /// Expansion tree of sealed primitives.
    pub expansion: Value,
    /// In-memory admission marker; durable status belongs to the gallery.
    pub review_flag: String,
    pub created_by_principal: String,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PendingCompositeLayer {
    pub entries: BTreeMap<String, PendingComposite>,
}

impl PendingCompositeLayer {
    pub fn insert(&mut self, entry: PendingComposite) -> Result<()> {
        ensure!(
            entry.review_flag == PENDING_REVIEW_FLAG,
            "pending composites must carry the pending-review flag"
        );
        ensure!(
            !entry.name.is_empty()
                && entry.name.len() <= 80
                && entry
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invalid pending composite name"
        );
        ensure!(
            self.entries.insert(entry.name.clone(), entry).is_none(),
            "duplicate pending composite"
        );
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&PendingComposite> {
        self.entries.get(name)
    }

    pub fn list(&self) -> Vec<&PendingComposite> {
        self.entries.values().collect()
    }
}

fn identifier(value: &str) -> bool {
    value.len() <= 64
        && value.starts_with(|c: char| c.is_ascii_alphabetic())
        && value.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        && !value.as_bytes().windows(5).any(|s| s.iter().all(u8::is_ascii_digit))
        && !matches!(value, "prototype" | "constructor" | "toString" | "valueOf" | "hasOwnProperty")
}

/// Only the definition crosses the boundary between the model and the
/// gallery. Do not silently drop extra keys (including identity or examples).
pub(super) fn definition_metadata(spec: &Value) -> Result<(&str, &str)> {
    let fields = spec.as_object().context("composite must be an object")?;
    ensure!(
        fields.len() == 5 && fields.contains_key("props_schema") && fields.contains_key("expansion")
            && spec["slots"].as_array().is_some_and(|s| s.len() == 1 && s[0] == "default"),
        "composite requires only name, description, props_schema, expansion and slots [\"default\"]"
    );
    let name = spec["name"].as_str().context("missing composite name")?;
    ensure!(identifier(name), "invalid composite name");
    let description = spec["description"].as_str().context("missing composite description")?;
    // A short purpose for semantic retrieval, not a URL, contact, identifier,
    // markup or multiline copy. Semantic privacy review remains a publish gate.
    ensure!(
        description.len() <= 240
            && description.trim() == description
            && description.chars().any(char::is_alphabetic)
            && description.chars().all(|c| c.is_alphabetic() || matches!(c, ' ' | ',' | '-' | '.' | '(' | ')'))
            && description.split('.').skip(1).all(|part| part.is_empty() || part.starts_with(' ')),
        "use a generic purpose of at most 240 bytes without identifiers, links or personal data"
    );
    Ok((name, description))
}

/// Deliberately small JSON Schema subset. In particular no retrieval,
/// recursion, regexes, annotations, default data or open objects.
fn scalar_properties(schema: &Value) -> Result<&serde_json::Map<String, Value>> {
    let fields = schema.as_object().context("props_schema must be an object")?;
    ensure!(
        fields.keys().all(|key| matches!(key.as_str(), "type" | "properties" | "required" | "additionalProperties"))
            && schema["type"] == "object" && schema["additionalProperties"] == false,
        "props_schema must be a closed object with only properties and required"
    );
    let properties = schema["properties"].as_object().context("props_schema.properties must be an object")?;
    ensure!(properties.len() <= 32, "composite exceeds 32 properties");
    for (name, field) in properties {
        ensure!(
            identifier(name)
                && field.as_object().is_some_and(|f| f.len() == 1)
                && matches!(field["type"].as_str(), Some("string" | "boolean" | "number" | "integer")),
            "props_schema.properties.{name} must be a named scalar with only type"
        );
    }
    if let Some(required) = fields.get("required") {
        let mut seen = BTreeSet::new();
        for key in required.as_array().context("props_schema.required must be an array")? {
            let key = key.as_str().context("required property must be a name")?;
            ensure!(properties.contains_key(key) && seen.insert(key), "unknown or duplicate required property {key}");
        }
    }
    Ok(properties)
}

fn enum_token(schema: &Value, value: &Value) -> bool {
    schema["enum"].as_array().is_some_and(|tokens| tokens.contains(value))
        || schema["anyOf"].as_array().is_some_and(|variants| {
            variants.iter().any(|variant| variant["enum"].as_array().is_some_and(|tokens| tokens.contains(value)))
        })
}

fn required(schema: &Value, key: &str) -> bool {
    schema["required"].as_array().is_some_and(|keys| keys.iter().any(|k| k == key))
}

/// Validate the same author-free document at generation, save and promotion.
/// Substitute typed witnesses in a bounded copy so that the pinned validator
/// owns graph, shape, required prop and profile checks. Never store this probe;
/// actual instances must still pass the sealed validator after expansion.
pub fn validate_definition(validator: &super::chat_canvas::ChatCanvasValidator, spec: &Value) -> Result<()> {
    super::validation_bounds::check_json(spec, super::validation_bounds::JsonLimits {
        max_depth: 10,
        max_nodes: 2048,
        max_bytes: 32 * 1024,
    })?;
    let (name, _) = definition_metadata(spec)?;
    let components = &validator.profile().components;
    ensure!(
        !components.iter().any(|component| component.name == name),
        "composite {name} would shadow a sealed component"
    );
    let schema = &spec["props_schema"];
    let properties = scalar_properties(schema)?;
    let mut used = BTreeSet::new();
    let expansion = &spec["expansion"];
    // Even when the live canvas accepts state, events or actions, stored
    // definitions have no such authority. Only the instance can supply data.
    ensure!(
        expansion.as_object().is_some_and(|object| object.len() == 2),
        "expansion must contain only root and elements"
    );
    let root = expansion["root"].as_str().context("expansion.root must be an element ID")?;
    let mut probe = expansion.clone();
    let elements = probe.get_mut("elements").and_then(Value::as_object_mut)
        .context("expansion.elements must be an object")?;
    ensure!(elements.len() <= 64, "composite exceeds 64 elements");
    for (id, element) in elements {
        ensure!(identifier(id), "use short structural element IDs starting with a letter");
        ensure!(
            element.as_object().is_some_and(|object| object.keys().all(|key| {
                matches!(key.as_str(), "type" | "props" | "children")
            })),
            "expansion.{id} may contain only type, props and children"
        );
        let kind = element["type"].as_str().with_context(|| format!("missing type at {id}"))?;
        let component = components.iter().find(|c| c.name == kind)
            .with_context(|| format!("expansion.{id} must use a sealed component, not {kind}"))?;
        if id == root || element["children"].as_array().is_some_and(|children| !children.is_empty()) {
            ensure!(component.slots.iter().any(|slot| slot == "default"),
                "expansion.{id} must accept the default slot");
        }
        let target = &component.props_schema;
        let props = element.get_mut("props").and_then(Value::as_object_mut)
            .with_context(|| format!("expansion.{id}.props must be an object"))?;
        for (key, value) in props {
            let field = target["properties"].get(key)
                .with_context(|| format!("unknown expansion prop {id}.{key}"))?;
            if value.is_null() {
                ensure!(
                    !matches!(key.as_str(), "label" | "alt" | "ariaLabel" | "text"),
                    "expansion.{id}.{key} needs an accessible name from $prop"
                );
                continue;
            }
            ensure!(
                !matches!(key.as_str(), "className" | "style" | "html" | "src" | "href" | "url" | "openPath" | "event" | "action" | "plugin" | "method"),
                "expansion.{id}.{key} cannot set styling, navigation or actions"
            );
            if key == "columns" && component.name == "Grid" {
                ensure!(
                    matches!(value.as_u64(), Some(1..=12)),
                    "expansion.{id}.columns requires a layout count from 1 to 12"
                );
                continue;
            }
            if let Some(reference) = value.as_object() {
                let binding = reference.get("$prop").and_then(Value::as_str)
                    .filter(|_| reference.len() == 1)
                    .with_context(|| format!("expansion.{id}.{key} requires a single $prop reference"))?;
                let (property, source) = properties.iter().find(|(name, _)| name.as_str() == binding)
                    .with_context(|| format!("undeclared $prop {binding} at {id}.{key}"))?;
                ensure!(
                    !required(target, key) || required(schema, binding),
                    "props_schema.required must include {binding} for {id}.{key}"
                );
                used.insert(property);
                // Enum-valued presentation must be a sealed literal, never an
                // unconstrained string masquerading as a presentation token.
                let ty = source["type"].as_str().context("missing property type")?;
                let accepts = |v: &Value| v == ty || (ty == "integer" && v == "number");
                ensure!(
                    field.get("enum").is_none()
                        && (accepts(&field["type"]) || field["type"].as_array().is_some_and(|ts| ts.iter().any(accepts))),
                    "incompatible {ty} $prop {binding} at {id}.{key}; match the sealed type or use a literal enum token"
                );
                *value = match ty {
                    "string" => Value::String("x".into()),
                    "boolean" => Value::Bool(false),
                    _ => Value::from(1),
                };
            } else {
                ensure!(
                    (value.is_string() && enum_token(field, value))
                        || (value.is_boolean() && matches!(key.as_str(), "centered" | "rounded" | "defaultOpen" | "initiallyOpen")),
                    "expansion.{id}.{key} must use $prop, a sealed enum or a layout token, not literal data"
                );
            }
        }
    }
    for key in properties.keys() {
        ensure!(used.contains(key), "unused composite property {key}");
    }
    validator.validate(&probe)
}

/// Validate that an expansion tree only references `allowed` component names
/// (sealed primitives plus other pending entries already in the layer).
pub fn validate_expansion(expansion: &Value, allowed: &BTreeSet<String>) -> Result<()> {
    let root = expansion
        .get("root")
        .and_then(Value::as_str)
        .context("composite expansion root missing")?;
    let elements = expansion
        .get("elements")
        .and_then(Value::as_object)
        .context("composite expansion elements missing")?;
    ensure!(
        elements.contains_key(root),
        "expansion root absent from elements"
    );
    for (id, element) in elements {
        ensure!(
            !id.is_empty() && id.len() <= 80,
            "invalid expansion element id"
        );
        let ty = element
            .get("type")
            .and_then(Value::as_str)
            .context("expansion element type missing")?;
        ensure!(
            allowed.contains(ty),
            "composite expansion references undeclared type {ty}"
        );
    }
    Ok(())
}

/// Merge sealed component names with pending names for validator admission.
pub fn admitted_names(
    sealed: impl IntoIterator<Item = String>,
    pending: &PendingCompositeLayer,
) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = sealed.into_iter().collect();
    names.extend(pending.entries.keys().cloned());
    names
}
