//! Public structural schema for the sealed chat Canvas. Runtime validation
//! additionally checks graph ownership, state resolution and repeat costs.

use serde_json::{Map, Value, json};

use super::{ActionDecl, ComponentDecl, JsonSchemaMode, RendererTarget};

pub(super) fn renderer_actions(
    actions: &[ActionDecl],
    renderer: RendererTarget,
) -> Vec<&ActionDecl> {
    actions.iter().filter(|action| action.renderers.contains(&renderer)).collect()
}

pub(super) fn spec_schema(
    components: &[ComponentDecl],
    actions: &[ActionDecl],
    renderer: RendererTarget,
    mode: JsonSchemaMode,
) -> Value {
    let mut definitions = Map::new();
    for action in renderer_actions(actions, renderer) {
        definitions.insert(action.name.clone(), json!({
            "type":"object", "additionalProperties":false,
            "properties":{"action":{"const":action.name},"params":action.params_schema},
            "required":["action","params"]
        }));
    }
    let path = json!({"type":"string","maxLength":512,"pattern":"^/[^/]"});
    let local = json!({"allOf":[path,{"not":{"pattern":"^/plugins(/|$)"}}]});
    let field = json!({"type":"string","minLength":1,"maxLength":512});
    let binding = |key: &str, value: &Value| json!({
        "type":"object", "properties":{(key):value}, "required":[key], "additionalProperties":false
    });
    definitions.insert("read".into(), json!({"oneOf":[binding("$state", &path),binding("$item", &field)]}));
    definitions.insert("write".into(), binding("$bindState", &local));
    definitions.insert("visible".into(), json!({"oneOf":[{"type":"boolean"},{
        "type":"object", "additionalProperties":false, "maxProperties":2,
        "oneOf":[{"required":["$state"]},{"required":["$item"]}],
        "properties":{"$state":path,"$item":field,"not":{"const":true},
            "eq":{"type":["string","boolean","number","null"]},
            "neq":{"type":["string","boolean","number","null"]}}
    }]}));
    definitions.insert("repeat".into(), json!({
        "type":"object", "additionalProperties":false, "required":["statePath"],
        "properties":{"statePath":local, "key":field}
    }));
    let variants: Vec<_> = components.iter().map(element_schema).collect();
    json!({
        "$schema":"http://json-schema.org/draft-07/schema#",
        "title":"Manifest-pinned chat Canvas",
        "type":"object", "required":["root","elements"], "additionalProperties":false,
        "properties":{
            "root":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,80}$"},
            "elements":{"type":"object","minProperties":1,"maxProperties":256,
                "propertyNames":{"pattern":"^[A-Za-z0-9_-]{1,80}$"},
                "additionalProperties":{"oneOf":variants}},
            "state":{"type":"object","properties":{"plugins":false}}
        },
        "definitions":definitions,
        "x-schema-mode":mode
    })
}

fn element_schema(component: &ComponentDecl) -> Value {
    let events: Map<_, _> = component.events.iter().map(|event| {
        let binding = if event == "press" && matches!(component.name.as_str(), "Button" | "applicationButton") {
            json!({"oneOf":[{"$ref":"#/definitions/setState"},{"$ref":"#/definitions/invokePlugin"}]})
        } else {
            json!({"$ref":"#/definitions/setState"})
        };
        (event.clone(), binding)
    }).collect();
    let mut props = component.props_schema.clone();
    if let Some(fields) = props.get_mut("properties").and_then(Value::as_object_mut) {
        for (key, field) in fields {
            if matches!(key.as_str(), "className" | "openPath" | "src" | "href" | "url" | "pluginId" | "member") {
                continue;
            }
            *field = if field["x-required-binding"] == true {
                json!({"$ref":"#/definitions/write"})
            } else if field["x-bindable"] == true {
                json!({"anyOf":[field,{"$ref":"#/definitions/read"},{"$ref":"#/definitions/write"}]})
            } else {
                json!({"anyOf":[field,{"$ref":"#/definitions/read"}]})
            };
        }
    }
    let split = component.name == "splitPane";
    let mut required = vec!["type", "props"];
    if split {
        required.push("children");
    }
    json!({
        "type":"object", "required":required, "additionalProperties":false,
        "properties":{
            "type":{"const":component.name}, "props":props,
            "children":{"type":"array","items":{"type":"string"},"uniqueItems":true,
                "minItems":if split {2} else {0},
                "maxItems":if component.slots.is_empty() {0} else if split {2} else {255}},
            "visible":{"$ref":"#/definitions/visible"},
            "on":{"type":"object","properties":events,"additionalProperties":false},
            "repeat":if component.slots.is_empty() {json!(false)} else {json!({"$ref":"#/definitions/repeat"})}
        }
    })
}
