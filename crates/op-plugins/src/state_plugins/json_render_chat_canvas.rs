//! The 3tched chat Canvas contract: the components a chat reply's canvas, a
//! saved gallery candidate and a promoted catalog entry are composed from.
//!
//! Generated declarations are sealed once. A drawing can own local state,
//! never seed or write the mounted feed, and only request a plugin operation
//! on an explicit press. Authorization still belongs to the mounted door.
use super::{ActionDecl, ComponentDecl, RendererTarget, application, validation_bounds};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[path = "json_render_chat_canvas_contract.rs"]
mod contract;

pub const PROFILE_ID: &str = "3tched-chat-canvas-v1";
/// Host controls that never appear inside a generated canvas.
const HOST_COMPONENTS: [&str; 3] = [
    "antigravityChatContainer",
    "chatRouterPicker",
    "chatMessage",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatCanvasEvidence {
    pub repository: String,
    pub source_revision: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"ce8bb06051ca0cf108f1bf72d49c3f3fc8a82628efc8a484e8fb39f255103c53","st":[26,950,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ /// sha256 of the imported export document.
    pub profile_sha256: String,
    /// Always source_checked: sealing is not a deployment attestation.
    pub assurance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatCanvasProfile {
    pub id: String,
    pub evidence: ChatCanvasEvidence,
    pub components: Vec<ComponentDecl>,
    // A persisted static profile predates actions. Never infer any grants.
    #[serde(default)]
    pub actions: Vec<ActionDecl>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"f72335c598adb9011c8bba029b1ec58cad9ccfd7db73c57e36856ff738a41bd1","st":[62,900,3],"unstructured":"no","semantic_type_hint":"size"} */ /// Largest serialized canvas.
    pub max_bytes: u64,
    pub max_elements: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"measurement","source_fingerprint":"048f98a7a6ea3d279b9307ebf76bc09a7ed00b629ccca695ca8cc3342098d7c2","st":[8,800,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Deepest element nesting below the root.
    pub max_depth: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportDocument {
    format: String,
    limits: ExportLimits,
    components: Vec<ExportComponent>,
    actions: Vec<application::Action>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportLimits {
    max_bytes: u64,
    max_elements: u64,
    max_depth: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportComponent {
    name: String,
    category: String,
    events: Vec<String>,
    description: String,
    slots: Vec<String>,
    props_schema: Value,
}

impl ChatCanvasProfile {
    fn imported() -> Result<Self> {
        let document: ExportDocument = serde_json::from_str(contract::PROFILE_JSON)
            .context("imported chat Canvas export is not a canvas profile document")?;
        ensure!(
            document.format == "3tched.canvas-profile.v1",
            "unsupported chat Canvas export format"
        );
        let components = document
            .components
            .into_iter()
            .map(|component| ComponentDecl {
                props: component
                    .props_schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .map(|properties| properties.keys().cloned().collect())
                    .unwrap_or_default(),
                name: component.name,
                category: component.category,
                props_schema: component.props_schema,
                slots: component.slots,
                events: component.events,
                description: component.description,
            })
            .collect();
        Ok(Self {
            id: PROFILE_ID.into(),
            evidence: ChatCanvasEvidence {
                repository: contract::SOURCE_REPOSITORY.into(),
                source_revision: contract::SOURCE_REVISION.into(),
                profile_sha256: contract::PROFILE_SHA256.into(),
                assurance: "source_checked".into(),
            },
            components,
            actions: document.actions.into_iter().map(|action| Ok(ActionDecl {
                params: action.params_schema["properties"].as_object()
                    .context("action parameters must be declared")?.keys().cloned().collect(),
                name: action.name,
                params_schema: action.params_schema,
                description: action.description,
                renderers: vec![RendererTarget::SvelteKit],
                mutates_state: true,
            })).collect::<Result<_>>()?,
            max_bytes: document.limits.max_bytes,
            max_elements: document.limits.max_elements,
            max_depth: document.limits.max_depth,
        })
    }
}

impl Default for ChatCanvasProfile {
    fn default() -> Self {
        Self::imported().expect("the imported chat Canvas export is a valid profile")
    }
}

/// Immutable validator for one chat Canvas profile, normally the one sealed
/// in the manifest-pinned json_render blob.
pub struct ChatCanvasValidator {
    profile: ChatCanvasProfile,
    props: BTreeMap<String, (usize, jsonschema::Validator)>,
    actions: BTreeMap<String, jsonschema::Validator>,
}

impl ChatCanvasValidator {
    pub fn new(profile: ChatCanvasProfile) -> Result<Self> {
        ensure!(profile.id == PROFILE_ID, "unsupported chat Canvas profile");
        ensure!(
            profile.evidence.assurance == "source_checked",
            "invalid chat Canvas evidence kind"
        );
        ensure!(
            (1..=200_000).contains(&profile.max_bytes)
                && (1..=256).contains(&profile.max_elements)
                && (1..=20).contains(&profile.max_depth),
            "invalid chat Canvas bounds"
        );
        ensure!(
            !profile.components.is_empty() && profile.components.len() <= 256,
            "invalid chat Canvas component set"
        );
        let mut props = BTreeMap::new();
        let mut names = BTreeSet::new();
        for (index, component) in profile.components.iter().enumerate() {
            ensure!(
                !HOST_COMPONENTS.contains(&component.name.as_str()),
                "host control cannot appear in a chat Canvas"
            );
            ensure!(
                names.insert(component.name.to_ascii_lowercase()),
                "duplicate chat Canvas component: {}", component.name
            );
            ensure!(
                component.slots.iter().all(|slot| slot == "default"),
                "unsupported chat Canvas slot"
            );
            let validator = application::compile(&component.props_schema)
                .with_context(|| format!("invalid props schema for {}", component.name))?;
            props.insert(component.name.clone(), (index, validator));
        }
        let mut actions = BTreeMap::new();
        for action in &profile.actions {
            ensure!(
                matches!(action.name.as_str(), "setState" | "invokePlugin")
                    && action.renderers.contains(&RendererTarget::SvelteKit)
                    && actions.insert(action.name.clone(), application::compile(&action.params_schema)?).is_none(),
                "unsupported or duplicate chat Canvas action: {}", action.name
            );
        }
        ensure!(actions.len() == 2, "incomplete chat Canvas action declarations");
        Ok(Self { profile, props, actions })
    }

    /// The validator for the profile sealed in a manifest-pinned json_render
    /// schema. The caller establishes catalog membership first.
    pub fn from_pinned_schema_json(schema_json: &str) -> Result<Self> {
        let schema: op_state_store::PluginSchema = serde_json::from_str(schema_json)
            .map_err(|_| anyhow::anyhow!("invalid pinned renderer schema"))?;
        ensure!(
            schema.name == "json_render",
            "pinned schema is not json_render"
        );
        let field = schema
            .fields
            .get("chat_canvas_profile")
            .context("sealed chat Canvas profile absent")?;
        let profile: ChatCanvasProfile = serde_json::from_value(serde_json::to_value(
            field
                .default
                .as_ref()
                .context("sealed chat Canvas profile has no authored value")?,
        )?)
        .map_err(|_| anyhow::anyhow!("invalid sealed chat Canvas profile"))?;
        Self::new(profile)
    }

    pub fn profile(&self) -> &ChatCanvasProfile {
        &self.profile
    }

    /// Normalize only documented legacy spellings, before lookup, validation
    /// or streaming. Unknown names remain available to component discovery.
    pub fn normalize(&self, spec: &mut Value) -> Result<()> {
        self.check_size(spec)?;
        let elements = spec.get_mut("elements").and_then(Value::as_object_mut)
            .context("Canvas elements must be an object")?;
        for (id, element) in elements {
            let Some(name) = element.get("type").and_then(Value::as_str) else { continue };
            let canonical = match name {
                "heading" | "Heading" => "Heading",
                "text" => "Text",
                "badge" | "Badge" => "Badge",
                "card" | "cardEl" | "Card" => "Card",
                "grid" => "Grid",
                "statCard" => "stat",
                _ => continue,
            };
            ensure!(self.props.contains_key(canonical), "component {canonical} not sealed");
            if name != canonical {
                element["type"] = Value::from(canonical);
            }
            let Some(props) = element.get_mut("props").and_then(Value::as_object_mut) else { continue };
            if canonical == "Heading" {
                if let Some(level @ 1..=4) = props.get("level").and_then(Value::as_u64) {
                    props.insert("level".into(), Value::from(format!("h{level}")));
                }
            }
            let rename = match canonical {
                "Card" => Some(("subtitle", "description")),
                "Badge" => Some(("label", "text")),
                _ => None,
            };
            if let Some((old, new)) = rename {
                if let Some(value) = props.remove(old) {
                    if !value.is_null() {
                        ensure!(
                            props.get(new).is_none_or(|current| current.is_null() || current == &value),
                            "{id}.props: conflicting {old} and {new}"
                        );
                        props.insert(new.into(), value);
                    }
                }
            }
        }
        Ok(())
    }

    fn check_size(&self, spec: &Value) -> Result<()> {
        validation_bounds::check_json(spec, validation_bounds::JsonLimits {
            max_depth: 64, max_nodes: 32_768, max_bytes: self.profile.max_bytes as usize,
        })
    }

    /// Require one reachable tree with closed props, bounded repeats, typed
    /// state bindings and only explicitly declared event/action pairs.
    pub fn validate(&self, spec: &Value) -> Result<()> {
        self.validate_with_pending(spec, &super::pending::PendingCompositeLayer::default())
    }

    /// Same as [`Self::validate`], but also admits per-identity pending
    /// composites flagged `pending-review` for the same generation turn.
    pub fn validate_with_pending(
        &self,
        spec: &Value,
        pending: &super::pending::PendingCompositeLayer,
    ) -> Result<()> {
        self.check_size(spec)?;
        let mut pending_props = BTreeMap::new();
        if !pending.entries.is_empty() {
            let allowed = super::pending::admitted_names(self.props.keys().cloned(), pending);
            for (name, entry) in &pending.entries {
                ensure!(
                    entry.review_flag == super::pending::PENDING_REVIEW_FLAG
                        && &entry.name == name && !self.props.contains_key(name)
                        && !HOST_COMPONENTS.contains(&name.as_str()),
                    "invalid pending component: {name}"
                );
                super::pending::validate_expansion(&entry.expansion, &allowed)?;
                pending_props.insert(name.as_str(), application::compile(&entry.props_schema)?);
            }
        }
        let object = spec.as_object().context("Canvas must be an object")?;
        ensure!(
            object.keys().all(|key| matches!(key.as_str(), "root" | "elements" | "state")),
            "Canvas supports only root, elements and state"
        );
        let root = spec["root"].as_str().context("Canvas root must be a string")?;
        let elements = spec["elements"].as_object().context("Canvas elements must be an object")?;
        ensure!(
            !elements.is_empty() && elements.len() as u64 <= self.profile.max_elements,
            "Canvas must contain 1–{} elements", self.profile.max_elements
        );
        let empty = Value::Object(Default::default());
        let state = object.get("state").unwrap_or(&empty);
        application::validate_state(state)?;
        let mut budget = application::BindingBudget::new();

        let mut seen = BTreeSet::new();
        // A repeat scopes its children, not its own props. Only the innermost
        // item is visible; count outer repetitions without allocating copies.
        let mut walk = vec![(root, 0u64, None::<&[Value]>, 1usize)];
        let mut expanded = 0usize;
        while let Some((id, depth, rows, factor)) = walk.pop() {
            valid_id(id)?;
            ensure!(depth <= self.profile.max_depth, "Canvas depth exceeded at {id}");
            ensure!(seen.insert(id), "Canvas cycle or shared child at {id}");
            expanded += factor;
            ensure!(expanded <= MAX_EXPANDED, "Canvas exceeds {MAX_EXPANDED} expanded elements");
            let element = elements.get(id).and_then(Value::as_object)
                .with_context(|| format!("missing child or invalid element: {id}"))?;
            for key in element.keys() {
                ensure!(
                    matches!(key.as_str(), "type" | "props" | "children" | "on" | "repeat" | "visible"),
                    "{id}: unsupported field {key}"
                );
            }
            let name = element.get("type").and_then(Value::as_str)
                .with_context(|| format!("{id}: component type missing"))?;
            let (schema, validator, slots, events): (&Value, &jsonschema::Validator, &[String], &[String]) =
                if let Some((index, validator)) = self.props.get(name) {
                    let component = &self.profile.components[*index];
                    (&component.props_schema, validator, &component.slots, &component.events)
                } else {
                    let entry = pending.get(name).with_context(|| format!("{id}: unknown Canvas component {name}"))?;
                    (&entry.props_schema, &pending_props[name], &entry.slots, &[])
                };
            let props = element.get("props").with_context(|| format!("{id}: props missing"))?;
            application::check_bindable_props(props, schema, state)
                .with_context(|| format!("{id} ({name})"))?;
            let mut validate_row = |item| -> Result<()> {
                let scope = Scope { state, item };
                scope.props(name, props, schema, validator, &mut budget)?;
                if let Some(visible) = element.get("visible") {
                    scope.visibility(visible)?;
                }
                if let Some(on) = element.get("on") {
                    for (event, binding) in on.as_object().context("on must be an object")? {
                        ensure!(events.contains(event), "undeclared event on.{event}");
                        let action = binding.get("action").and_then(Value::as_str)
                            .context("event requires an action")?;
                        ensure!(
                            binding.as_object().is_some_and(|b| b.len() == 2 && b.contains_key("params")),
                            "events support only action and params"
                        );
                        let params = &binding["params"];
                        application::validate_action_fields(name, event, action, params)?;
                        let action_validator = self.actions.get(action).context("unsealed action")?;
                        validate_schema(action_validator, params, &[], "params")?;
                        scope.arguments(params)?;
                    }
                }
                Ok(())
            };
            match rows {
                None => validate_row(Item::Outside).with_context(|| format!("{id} ({name})"))?,
                Some([]) => validate_row(Item::Empty).with_context(|| format!("{id} ({name})"))?,
                Some(items) => {
                    for (index, row) in items.iter().enumerate() {
                        validate_row(Item::Row(row)).with_context(|| format!("{id} ({name}), item {index}"))?;
                    }
                }
            }
            let children = match element.get("children") {
                Some(children) => children.as_array().with_context(|| format!("{id}: children must be an array"))?.as_slice(),
                None => &[],
            };
            ensure!(children.is_empty() || !slots.is_empty(), "{id}: {name} has no child slot");
            ensure!(name != "splitPane" || children.len() == 2, "{id}: splitPane requires two children");
            let (rows, factor) = if let Some(repeat) = element.get("repeat") {
                ensure!(!children.is_empty(), "{id}: repeat requires children");
                let items = repeat_rows(state, repeat).with_context(|| format!("{id}.repeat"))?;
                (Some(items), factor * items.len().max(1))
            } else {
                (rows, factor)
            };
            for child in children {
                let key = child.as_str().with_context(|| format!("{id}: children must be IDs"))?;
                walk.push((key, depth + 1, rows, factor));
            }
        }
        ensure!(seen.len() == elements.len(), "Canvas has unreachable elements");
        Ok(())
    }
}

pub const STATE_BINDING_ROOT: &str = "/plugins/";
const MAX_EXPANDED: usize = 2048;

fn repeat_rows<'a>(state: &'a Value, repeat: &Value) -> Result<&'a [Value]> {
    let fields = repeat.as_object().context("repeat must be an object")?;
    ensure!(
        fields.keys().all(|key| matches!(key.as_str(), "statePath" | "key")),
        "repeat supports only statePath and key"
    );
    let path = repeat["statePath"].as_str().context("repeat requires statePath")?;
    application::local_pointer(path)?;
    let rows = state.pointer(path).and_then(Value::as_array).context("repeat requires a local array")?;
    ensure!(rows.len() <= 128, "repeat exceeds 128 items");
    if let Some(key) = fields.get("key") {
        let key = key.as_str().filter(|key| application::safe_key(key)).context("invalid repeat key")?;
        let mut keys = BTreeSet::new();
        for row in rows {
            let value = row.get(key).context("repeat key absent from row")?;
            ensure!(
                (value.is_number() || value.as_str().is_some_and(|s| !s.is_empty()))
                    && keys.insert(value.to_string()),
                "repeat keys must be unique strings or numbers"
            );
        }
    }
    Ok(rows)
}

#[derive(Clone, Copy)]
enum Item<'a> {
    Outside,
    Empty,
    Row(&'a Value),
}

struct Scope<'a> {
    state: &'a Value,
    item: Item<'a>,
}

impl<'a> Scope<'a> {
    /// None means a live value or an empty repeat has no local sample. Never
    /// treat an absent local pointer or an undeclared prop as deferred.
    fn read(&self, key: &str, path: &Value) -> Result<Option<&'a Value>> {
        let path = path.as_str().context("binding must be a string")?;
        match key {
            "$state" | "$bindState" => {
                application::pointer(path)?;
                if key == "$state" && path.starts_with(STATE_BINDING_ROOT) {
                    return Ok(None);
                }
                Ok(Some(self.state.pointer(path).with_context(|| format!("state path absent: {path}"))?))
            }
            "$item" => {
                ensure!(application::safe_key(path) && !path.starts_with('$'), "invalid item field");
                match self.item {
                    Item::Outside => anyhow::bail!("$item outside a repeat"),
                    Item::Empty => Ok(None),
                    Item::Row(row) => Ok(Some(row.get(path).with_context(|| format!("item field absent: {path}"))?)),
                }
            }
            _ => anyhow::bail!("unsupported expression {key}"),
        }
    }

    fn props(
        &self,
        name: &str,
        props: &Value,
        schema: &Value,
        validator: &jsonschema::Validator,
        budget: &mut application::BindingBudget,
    ) -> Result<()> {
        let mut resolved = std::borrow::Cow::Borrowed(props);
        let mut deferred = Vec::new();
        for (key, value) in props.as_object().context("props must be an object")? {
            let expression = value.as_object().and_then(|object| object.iter().find(|(k, _)| k.starts_with('$')));
            if let Some((kind, path)) = expression {
                ensure!(
                    value.as_object().is_some_and(|o| o.len() == 1)
                        && schema["properties"].get(key).is_some()
                        && !matches!(key.as_str(), "className" | "openPath" | "src" | "href" | "url" | "pluginId" | "member"),
                    "invalid binding for props.{key}"
                );
                match self.read(kind, path)? {
                    Some(bound) => resolved.to_mut()[key] = budget.copy(bound)?,
                    None => {
                        deferred.push(key.as_str());
                        resolved.to_mut()[key] = Value::Null;
                    }
                }
            } else {
                application::check_data(value)?;
            }
        }
        validate_schema(validator, &resolved, &deferred, "props")?;
        if deferred.is_empty() {
            application::check_values(name, &resolved)?;
        }
        Ok(())
    }

    fn visibility(&self, value: &Value) -> Result<()> {
        if value.is_boolean() {
            return Ok(());
        }
        let condition = value.as_object().context("visible must be boolean or a condition")?;
        let (key, path) = condition.iter().find(|(key, _)| matches!(key.as_str(), "$state" | "$item"))
            .context("visible requires $state or $item")?;
        self.read(key, path)?;
        ensure!(condition.len() <= 2, "visible supports one comparison");
        for (op, operand) in condition {
            if op != key {
                application::check_data(operand)?;
                ensure!(
                    (op == "not" && operand == true)
                        || (matches!(op.as_str(), "eq" | "neq") && !operand.is_object() && !operand.is_array()),
                    "invalid visibility comparison: {op}"
                );
            }
        }
        Ok(())
    }

    fn arguments(&self, value: &Value) -> Result<()> {
        match value {
            Value::Object(fields) => {
                for (key, child) in fields {
                    if key.starts_with('$') {
                        ensure!(fields.len() == 1 && key != "$bindState", "invalid action expression");
                        self.read(key, child)?;
                    } else {
                        application::check_field(key, child)?;
                        self.arguments(child)?;
                    }
                }
                Ok(())
            }
            Value::Array(items) => items.iter().try_for_each(|child| self.arguments(child)),
            _ => application::check_data(value),
        }
    }
}

fn validate_schema(
    validator: &jsonschema::Validator,
    value: &Value,
    deferred: &[&str],
    field: &str,
) -> Result<()> {
    for error in validator.iter_errors(value) {
        let path = error.instance_path.to_string();
        if !path.strip_prefix('/').is_some_and(|key| deferred.contains(&key)) {
            // A schema error can include the entire offending value; keep the
            // repair message bounded even for a large array or nested object.
            anyhow::bail!("invalid {field}{path} ({}): {:.320}", error.schema_path, error.to_string());
        }
    }
    Ok(())
}

fn valid_id(id: &str) -> Result<()> {
    ensure!(
        application::safe_key(id)
            && id.len() <= 80
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "Invalid Canvas element ID"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn validator() -> ChatCanvasValidator {
        ChatCanvasValidator::new(ChatCanvasProfile::default()).unwrap()
    }

    fn sample() -> Value {
        json!({
            "root": "page",
            "elements": {
                "page": {"type": "Stack", "props": {"direction": "vertical", "gap": "md", "align": "stretch", "justify": "start", "className": null}, "children": ["title", "metric"]},
                "title": {"type": "Heading", "props": {"text": "Proposal", "level": "h2"}, "children": []},
                "metric": {"type": "Badge", "props": {"text": "Nodes: 4", "variant": "secondary"}, "children": []}
            }
        })
    }

    #[test]
    fn imported_profile_is_the_ui_export() {
        let profile = ChatCanvasProfile::default();
        assert_eq!(profile.id, PROFILE_ID);
        assert_eq!(profile.evidence.profile_sha256.len(), 64);
        assert!(!profile.evidence.source_revision.contains("modified"));
        for name in [
            "container",
            "Heading",
            "stat",
            "dashboardPanel",
            "dashboardTable",
        ] {
            assert!(
                profile
                    .components
                    .iter()
                    .any(|component| component.name == name),
                "{name} is in the chat Canvas"
            );
        }
        use sha2::Digest;
        assert_eq!(
            format!(
                "{:x}",
                sha2::Sha256::digest(contract::PROFILE_JSON.as_bytes())
            ),
            contract::PROFILE_SHA256
        );
    }

    #[test]
    fn accepts_a_catalog_composition() {
        validator().validate(&sample()).unwrap();
    }

    #[test]
    fn live_state_is_read_only_and_local_bindings_must_exist() {
        let validator = validator();
        let (id, prop) = sample()["elements"]
            .as_object()
            .unwrap()
            .iter()
            .find_map(|(id, element)| {
                element["props"].as_object().and_then(|props| {
                    props
                        .iter()
                        .find(|(_, v)| v.is_string())
                        .map(|(k, _)| (id.clone(), k.clone()))
                })
            })
            .expect("sample has a string prop");
        let mut bound = sample();
        bound["elements"][&id]["props"][&prop] =
            json!({"$state": "/plugins/net/~1org~1opdbus~1plugins~1net"});
        validator.validate(&bound).unwrap();
        for refused in [
            json!({"$bindState": "/plugins/net/x"}),
            json!({"$state": "/secrets/x"}),
            json!({"$state": "/plugins/"}),
            json!({"$state": "/plugins/net/x", "$else": 1}),
            json!({"$cond": {"$state": "/plugins/net/x"}, "$then": "a", "$else": "b"}),
            json!({"$template": "${/plugins/net/x}"}),
        ] {
            let mut spec = sample();
            spec["elements"][&id]["props"][&prop] = refused.clone();
            assert!(validator.validate(&spec).is_err(), "{refused}");
        }
    }

    #[test]
    fn rejects_what_the_ui_rejects() {
        let validator = validator();
        let mut cases = Vec::new();
        let mut extra = sample();
        extra["state"] = json!({"plugins":{}});
        cases.push(extra);
        let mut action = sample();
        action["elements"]["title"]["on"] = json!({"press": {"action": "setState"}});
        cases.push(action);
        let mut undeclared = sample();
        undeclared["elements"]["title"]["props"]["html"] = json!("<script>");
        cases.push(undeclared);
        let mut unknown = sample();
        unknown["elements"]["title"]["type"] = json!("chatRouterPicker");
        cases.push(unknown);
        let mut orphan = sample();
        orphan["elements"]["loose"] =
            json!({"type": "Text", "props": {"text": "x"}});
        cases.push(orphan);
        let mut cycle = sample();
        cycle["elements"]["metric"]["children"] = json!(["page"]);
        cases.push(cycle);
        let mut missing = sample();
        missing["elements"]["page"]["children"] = json!(["title", "absent"]);
        cases.push(missing);
        let mut bad_id = sample();
        bad_id["root"] = json!("page one");
        cases.push(bad_id);
        for case in cases {
            assert!(validator.validate(&case).is_err(), "{case}");
        }
    }

    #[test]
    fn host_controls_and_open_props_are_refused() {
        let mut profile = ChatCanvasProfile::default();
        profile.components[0].name = "chatRouterPicker".into();
        assert!(ChatCanvasValidator::new(profile).is_err());
        let mut profile = ChatCanvasProfile::default();
        profile.components[0].props_schema["additionalProperties"] = json!(true);
        assert!(ChatCanvasValidator::new(profile).is_err());
    }
}
