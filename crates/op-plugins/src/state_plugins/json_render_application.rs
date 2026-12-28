//! Whole-application SvelteKit contract generated with the chat catalog.
//! This consumer also requires pinned targets for backend actions.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplicationProfile {
    pub format: String,
    pub limits: Limits,
    pub components: Vec<Component>,
    pub actions: Vec<Action>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_elements: usize,
    pub max_depth: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub name: String,
    pub description: String,
    pub slots: Vec<String>,
    pub events: Vec<String>,
    pub props_schema: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_bindings: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"da1e962d2326503af1155f51b79a1abe67090f0689fa62fde7162867baffc042","st":[35,850,3],"unstructured":"no","semantic_type_hint":"map"} */ /// UI-authored cross-field constraints, applied after resolving state bindings.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub string_item_fields: BTreeMap<String, Vec<String>>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub name: String,
    pub description: String,
    pub params_schema: Value,
}
impl Default for ApplicationProfile {
    fn default() -> Self {
        serde_json::from_str(include_str!("json_render_application_profile.json"))
            .expect("UI-authored application profile must be valid")
    }
}

pub struct ApplicationValidator {
    profile: ApplicationProfile,
    props: BTreeMap<String, jsonschema::Validator>,
    actions: BTreeMap<String, jsonschema::Validator>,
}
pub(super) fn compile(schema: &Value) -> Result<jsonschema::Validator> {
    super::validation_bounds::check_json(
        schema,
        super::validation_bounds::JsonLimits {
            max_depth: 32,
            max_nodes: 4096,
            max_bytes: 65_536,
        },
    )?;
    let mut pending = vec![schema];
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(object) => {
                ensure!(
                    !object.keys().any(|key| matches!(key.as_str(), "$ref" | "$dynamicRef" | "$recursiveRef")),
                    "application schemas must be inline"
                );
                pending.extend(object.values());
            }
            Value::Array(array) => pending.extend(array),
            _ => {}
        }
    }
    ensure!(
        schema["additionalProperties"] == false,
        "application schemas must be closed"
    );
    jsonschema::validator_for(schema).map_err(|_| anyhow::anyhow!("invalid application schema"))
}
impl ApplicationValidator {
    pub fn new(profile: ApplicationProfile) -> Result<Self> {
        ensure!(
            profile.format == "3tched.application-profile.v1",
            "unsupported application profile"
        );
        ensure!(
            (1..=200_000).contains(&profile.limits.max_bytes)
                && (1..=256).contains(&profile.limits.max_elements)
                && (1..=20).contains(&profile.limits.max_depth),
            "invalid application limits"
        );
        ensure!(
            !profile.components.is_empty() && profile.components.len() <= 256,
            "invalid application component set"
        );
        let mut props = BTreeMap::new();
        for component in &profile.components {
            ensure!(
                component.slots.iter().all(|slot| slot == "default"),
                "unsupported application slot"
            );
            ensure!(
                props
                    .insert(component.name.clone(), compile(&component.props_schema)?)
                    .is_none(),
                "duplicate application component"
            );
        }
        let mut actions = BTreeMap::new();
        for action in &profile.actions {
            ensure!(
                matches!(action.name.as_str(), "setState" | "invokePlugin"),
                "unsupported application action"
            );
            ensure!(
                actions
                    .insert(action.name.clone(), compile(&action.params_schema)?)
                    .is_none(),
                "duplicate application action"
            );
        }
        ensure!(actions.len() == 2, "application action contract incomplete");
        Ok(Self {
            profile,
            props,
            actions,
        })
    }
    pub fn from_pinned_schema_json(json: &str) -> Result<Self> {
        let schema: op_state_store::PluginSchema = serde_json::from_str(json)?;
        ensure!(
            schema.name == "json_render",
            "pinned schema is not json_render"
        );
        let field = schema
            .fields
            .get("application_profile")
            .context("sealed application profile absent")?;
        Self::new(serde_json::from_value(serde_json::to_value(
            field
                .default
                .as_ref()
                .context("application profile has no value")?,
        )?)?)
    }
    pub fn profile(&self) -> &ApplicationProfile {
        &self.profile
    }
    pub fn validate(&self, spec: &Value) -> Result<()> {
        self.validate_with_targets(spec, &|_, _, _, _, _| {
            anyhow::bail!("target contract resolver required")
        })
    }
    pub fn validate_with_targets(
        &self,
        spec: &Value,
        target: &impl Fn(&str, &str, &str, &str, &Value) -> Result<()>,
    ) -> Result<()> {
        super::validation_bounds::check_json(
            spec,
            super::validation_bounds::JsonLimits {
                max_depth: 64,
                max_nodes: 32_768,
                max_bytes: self.profile.limits.max_bytes,
            },
        )?;
        let object = spec.as_object().context("application must be an object")?;
        ensure!(
            object.keys().all(|key| matches!(
                key.as_str(),
                "root" | "elements" | "state" | "target_contracts"
            )),
            "unsupported application field"
        );
        let root = spec["root"].as_str().context("application root missing")?;
        let elements = spec["elements"]
            .as_object()
            .context("application elements missing")?;
        ensure!(
            !elements.is_empty() && elements.len() <= self.profile.limits.max_elements,
            "application element bound exceeded"
        );
        let empty = serde_json::json!({});
        let state = object.get("state").unwrap_or(&empty);
        validate_state(state)?;
        let mut budget = BindingBudget::new();
        if let Some(pins) = object.get("target_contracts") {
            let pins = pins.as_object().context("target pins must be an object")?;
            ensure!(
                pins.len() <= 256
                    && pins.iter().all(|(plugin, hash)| !plugin.is_empty()
                        && hash
                            .as_str()
                            .is_some_and(|hash| !hash.is_empty() && hash.len() <= 256)),
                "invalid target pins"
            );
        }
        for (id, element) in elements {
            ensure!(
                safe_key(id)
                    && id.len() <= 80
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                "invalid application element id"
            );
            let element = element.as_object().context("invalid application element")?;
            ensure!(
                element
                    .keys()
                    .all(|key| matches!(key.as_str(), "type" | "props" | "children" | "on")),
                "unsupported application element field"
            );
            let name = element
                .get("type")
                .and_then(Value::as_str)
                .context("component type missing")?;
            let declaration = self
                .profile
                .components
                .iter()
                .find(|component| component.name == name)
                .context("undeclared application component")?;
            let props = element.get("props").context("component props missing")?;
            check_bindable_props(props, &declaration.props_schema, state)?;
            let resolved = resolve(props, state, true, &mut budget)?;
            ensure!(
                props.is_object() && self.props[name].is_valid(&resolved),
                "application props rejected"
            );
            check_values(name, &resolved)?;
            for (items, selectors) in &declaration.string_item_fields {
                let items = resolved
                    .get(items)
                    .and_then(Value::as_array)
                    .context("application option list missing")?;
                for selector in selectors {
                    let field = resolved
                        .get(selector)
                        .and_then(Value::as_str)
                        .context("application option field missing")?;
                    ensure!(
                        items
                            .iter()
                            .all(|item| item.get(field).is_some_and(Value::is_string)),
                        "application options require the declared string fields"
                    );
                }
            }
            for property in &declaration.required_bindings {
                ensure!(
                    props
                        .get(property)
                        .and_then(Value::as_object)
                        .is_some_and(|binding| binding.len() == 1
                            && binding.get("$bindState").is_some_and(Value::is_string)),
                    "interactive property requires a writable state binding"
                );
            }
            if let Some(children) = element.get("children") {
                let children = children.as_array().context("children must be ids")?;
                ensure!(
                    children.iter().all(Value::is_string)
                        && (!declaration.slots.is_empty() || children.is_empty()),
                    "component has no child slot"
                );
            }
            if let Some(on) = element.get("on") {
                for (event, binding) in on.as_object().context("events must be an object")? {
                    ensure!(
                        declaration.events.contains(event),
                        "undeclared component event"
                    );
                    let binding = binding.as_object().context("invalid action binding")?;
                    ensure!(
                        binding.len() == 2
                            && binding.contains_key("action")
                            && binding.contains_key("params"),
                        "invalid action binding fields"
                    );
                    let action = binding["action"].as_str().context("action name missing")?;
                    let raw = &binding["params"];
                    validate_action_fields(name, event, action, raw)?;
                    let params = resolve(raw, state, false, &mut budget)?;
                    ensure!(
                        self.actions
                            .get(action)
                            .is_some_and(|validator| validator.is_valid(&params)),
                        "undeclared or invalid application action"
                    );
                    match action {
                        "setState" => {}
                        "invokePlugin" => {
                            let plugin =
                                params["plugin"].as_str().context("target plugin missing")?;
                            let method =
                                params["method"].as_str().context("target method missing")?;
                            let capability = params["capability"]
                                .as_str()
                                .context("target capability missing")?;
                            let hash = spec["target_contracts"]
                                .get(plugin)
                                .and_then(Value::as_str)
                                .context("target plugin pin missing")?;
                            target(plugin, method, hash, capability, &params["arguments"])?;
                        }
                        _ => anyhow::bail!("unsupported application action"),
                    }
                }
            }
        }
        let mut seen = BTreeSet::new();
        let mut pending = vec![(root, 0)];
        while let Some((id, depth)) = pending.pop() {
            ensure!(
                depth <= self.profile.limits.max_depth
                    && seen.insert(id)
                    && elements.contains_key(id),
                "application graph is missing, cyclic, shared or too deep"
            );
            if let Some(children) = elements[id].get("children").and_then(Value::as_array) {
                pending.extend(
                    children
                        .iter()
                        .map(|child| (child.as_str().expect("checked child"), depth + 1)),
                );
            }
        }
        ensure!(
            seen.len() == elements.len(),
            "unreachable application elements"
        );
        Ok(())
    }
}
/// Live state is provided by the identity's subscription, never by the spec.
pub(super) fn validate_state(state: &Value) -> Result<()> {
    ensure!(state.is_object() && state.get("plugins").is_none(), "state must be an object without plugins");
    check_data(state)
}

pub(super) fn safe_key(key: &str) -> bool {
    !matches!(key, "__proto__" | "constructor" | "prototype")
        && !key.is_empty()
        && !key.chars().any(char::is_control)
}

pub(super) fn check_field(key: &str, value: &Value) -> Result<()> {
    ensure!(
        safe_key(key) && !key.starts_with('$')
            && !matches!(key, "html" | "innerHTML" | "dangerouslySetInnerHTML" | "script" | "style" | "css")
            && (key != "className" || value.is_null()),
        "unsafe or unsupported data field: {key}"
    );
    Ok(())
}

pub(super) fn check_data(value: &Value) -> Result<()> {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                check_field(key, child)?;
                check_data(child)?;
            }
        }
        Value::Array(values) => {
            for child in values {
                check_data(child)?;
            }
        }
        Value::String(text) if text.contains('<') => {
            ensure!(
                !text.as_bytes().windows(7).any(|s| s.eq_ignore_ascii_case(b"<script"))
                    && !text.as_bytes().windows(6).any(|s| s.eq_ignore_ascii_case(b"<style")),
                "executable markup and styles are not allowed"
            );
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn check_bindable_props(props: &Value, schema: &Value, state: &Value) -> Result<()> {
    for (key, prop) in props.as_object().context("props must be an object")? {
        check_field(key, prop)?;
        let field = &schema["properties"][key];
        let binding = prop.get("$bindState");
        ensure!(
            field["x-required-binding"] != true || binding.is_some(),
            "props.{key} requires a writable state binding"
        );
        if let Some(path) = binding {
            ensure!(field["x-bindable"] == true, "props.{key} is not writable");
            local_pointer(path.as_str().context("binding must be a pointer")?)?;
        }
        if key == "openPath" {
            let path = prop.as_str().context("openPath must be a literal pointer")?;
            local_pointer(path)?;
            ensure!(state.pointer(path).is_some_and(Value::is_boolean), "openPath requires a local boolean");
        }
    }
    Ok(())
}

/// Relational constraints the individual JSON Schema fields cannot encode.
pub(super) fn check_values(name: &str, props: &Value) -> Result<()> {
    match name {
        "Table" | "dashboardTable" => {
            let count = props["columns"].as_array().context("columns must be an array")?.len();
            for row in props["rows"].as_array().context("rows must be an array")? {
                let cells = if name == "Table" { row } else { &row["cells"] };
                ensure!(cells.as_array().is_some_and(|cells| cells.len() == count),
                    "each table row requires exactly {count} cells");
            }
        }
        "ToggleGroup" if !props["value"].is_null() => {
            ensure!(
                props["value"].is_array() == (props["type"] == "multiple"),
                "multiple selection requires a list; single selection requires a string"
            );
        }
        "Slider" => {
            let min = props["min"].as_f64().unwrap_or(0.0);
            let max = props["max"].as_f64().unwrap_or(100.0);
            ensure!(
                min < max && props["value"].as_f64().is_none_or(|value| (min..=max).contains(&value)),
                "slider must have an increasing range containing its value"
            );
        }
        "Progress" => {
            let max = props["max"].as_f64().unwrap_or(100.0);
            ensure!(props["value"].as_f64().is_some_and(|v| v <= max), "progress exceeds its maximum");
        }
        "Pagination" => {
            ensure!(
                props["page"].as_u64().unwrap_or(1) <= props["totalPages"].as_u64().unwrap_or(0),
                "page exceeds totalPages"
            );
        }
        "applicationSelect" => {
            let mut ids = BTreeSet::new();
            for item in props["options"].as_array().context("options must be an array")? {
                let id = item["id"].as_str().context("option id missing")?;
                ensure!(ids.insert(id), "duplicate option id");
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn validate_action_fields(name: &str, event: &str, action: &str, params: &Value) -> Result<()> {
    match action {
        "setState" => local_pointer(params["statePath"].as_str().context("setState requires a literal statePath")?),
        "invokePlugin" => {
            ensure!(
                matches!(name, "Button" | "applicationButton") && event == "press",
                "invokePlugin requires an explicit button press"
            );
            ensure!(
                params["plugin"].as_str().is_some_and(safe_key)
                    && params["method"].as_str().is_some_and(safe_key)
                    && params.get("capability").is_none_or(Value::is_string)
                    && params["arguments"].as_object().is_some_and(|args| {
                        args.keys().all(|key| !key.starts_with('$'))
                    }),
                "invokePlugin requires a literal target and object arguments"
            );
            ensure!(
                !matches!((params["plugin"].as_str(), params["method"].as_str()),
                    (Some("elevation"), Some("change_grant")) |
                    (Some("json_render"), Some("promote_candidate" | "get_generator_context" | "set_generator_context"))),
                "generated controls cannot change grants, publish or manage generator context"
            );
            if let Some(path) = params.get("resultStatePath") {
                local_pointer(path.as_str().context("resultStatePath must be a literal pointer")?)?;
            }
            Ok(())
        }
        _ => anyhow::bail!("unsupported action: {action}"),
    }
}

pub(super) fn local_pointer(path: &str) -> Result<()> {
    ensure!(path != "/plugins" && !path.starts_with("/plugins/"), "/plugins is read-only");
    pointer(path)
}

pub(super) fn pointer(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/') && path.len() <= 512,
        "invalid application state pointer"
    );
    for segment in path[1..].split('/') {
        let mut chars = segment.chars();
        while let Some(ch) = chars.next() {
            if ch == '~' {
                ensure!(
                    matches!(chars.next(), Some('0' | '1')),
                    "invalid state pointer escape"
                );
            }
        }
        // Decoding ~0 and ~1 cannot produce a reserved name or a control byte.
        ensure!(safe_key(segment), "unsafe application state pointer");
    }
    Ok(())
}

/// Many short pointers can all refer to the same large subtree. Charge the
/// total expanded payload before cloning it, not just the input document.
pub(super) struct BindingBudget(usize);

impl BindingBudget {
    pub(super) fn new() -> Self {
        Self(4 * 1024 * 1024)
    }

    fn charge(&mut self, size: usize) -> Result<()> {
        self.0 = self.0.checked_sub(size).context("resolved bindings exceed the Canvas data limit")?;
        Ok(())
    }

    fn account(&mut self, value: &Value) -> Result<()> {
        self.charge(std::mem::size_of::<Value>())?;
        match value {
            Value::String(text) => self.charge(text.len())?,
            Value::Object(object) => {
                for (key, child) in object {
                    self.charge(key.len())?;
                    self.account(child)?;
                }
            }
            Value::Array(values) => {
                for child in values {
                    self.account(child)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn copy(&mut self, value: &Value) -> Result<Value> {
        self.account(value)?;
        Ok(value.clone())
    }
}

fn resolve(value: &Value, state: &Value, props: bool, budget: &mut BindingBudget) -> Result<Value> {
    match value {
        Value::Object(object) => {
            if let Some(path) = object.get("$state").or_else(|| object.get("$bindState")) {
                ensure!(
                    object.len() == 1 && (props || !object.contains_key("$bindState")),
                    "invalid application binding"
                );
                let path = path.as_str().context("binding path must be a string")?;
                local_pointer(path)?;
                return budget.copy(state.pointer(path).context("application binding state is absent")?);
            }
            let mut resolved = serde_json::Map::new();
            for (key, child) in object {
                check_field(key, child)?;
                let writable = props && child.get("$bindState").is_some();
                resolved.insert(key.clone(), resolve(child, state, writable, budget)?);
            }
            Ok(Value::Object(resolved))
        }
        Value::Array(values) => Ok(Value::Array(
            values
                .iter()
                .map(|value| resolve(value, state, false, budget))
                .collect::<Result<_>>()?,
        )),
        _ => {
            check_data(value)?;
            Ok(value.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn select_checks_named_string_fields_after_resolving_bindings() {
        let validator = ApplicationValidator::new(ApplicationProfile::default()).unwrap();
        let mut spec = json!({
            "root":"select",
            "elements":{"select":{"type":"applicationSelect","props":{
                "label":"Model","value":{"$bindState":"/selected"},
                "options":{"$state":"/options"},"valueField":"id","labelField":"name"
            }}},
            "state":{"selected":"m","options":[{"id":"m","name":"Model"}]}
        });
        assert!(validator.validate(&spec).is_ok());
        for options in [
            json!([{"id":"m"}]),
            json!([{"id":7,"name":"Model"}]),
            json!([{"id":"m","name":null}]),
        ] {
            spec["state"]["options"] = options;
            assert!(validator.validate(&spec).is_err());
        }
        spec["state"]["options"] = json!([]);
        assert!(validator.validate(&spec).is_ok());
    }
}
