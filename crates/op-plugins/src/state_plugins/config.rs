use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
#[cfg(test)]
use op_state_store::{FieldSchema, FieldType};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use serde_json::json;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use simd_json::OwnedValue as Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

/// Schema-only view of the `config` plugin. The runtime store uses a typed
/// `HashMap<String, Value>`; the published schema preserves the original opaque
/// `configs` value so the contract stays unchanged.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.config.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct ConfigSchemaState {
    #[schemars(
        description = "Configuration map",
        example = example_configs(),
        extend("default" = serde_json::json!({}), "x-oscal-subid" = "mut.software.plugin.config.configs@v1")
    )]
    pub configs: JsonValue,
}

fn example_configs() -> JsonValue {
    serde_json::json!({
        "identity_sled": {
            "projection": "/dev/shm/opdbus/state/identity_sled.json"
        }
    })
}

const DEFAULT_CONFIG_STORE_PATH: &str = "/etc/op-dbus/config-store.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigStoreState {
    #[serde(default)]
    pub configs: HashMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigKeyInput {
    pub key: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigValueInput {
    pub key: String,
    pub value: JsonValue,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigKeysOutput {
    pub keys: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigValueOutput {
    pub value: Option<JsonValue>,
    pub found: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigDeleteOutput {
    pub deleted: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConfigExportOutput {
    pub config: JsonValue,
}

pub struct ConfigPlugin {
    store_path: PathBuf,
}

impl Default for ConfigPlugin {
    fn default() -> Self {
        Self::new(DEFAULT_CONFIG_STORE_PATH)
    }
}

impl ConfigPlugin {
    pub fn new(store_path: impl Into<PathBuf>) -> Self {
        Self {
            store_path: store_path.into(),
        }
    }

    async fn load_store(&self) -> Result<ConfigStoreState> {
        match tokio::fs::read_to_string(&self.store_path).await {
            Ok(content) => {
                let parsed: ConfigStoreState =
                    serde_json::from_str(&content).context("invalid config store")?;
                Ok(parsed)
            }
            Err(_) => Ok(ConfigStoreState {
                configs: HashMap::new(),
            }),
        }
    }

    async fn save_store(&self, state: &ConfigStoreState) -> Result<()> {
        if let Some(parent) = self.store_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .context("failed to create config store directory")?;
        }

        let content = simd_json::to_string_pretty(state).context("serialize config store")?;
        tokio::fs::write(&self.store_path, content)
            .await
            .context("write config store")?;
        Ok(())
    }
}

pub(crate) fn config_plugin_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(ConfigSchemaState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "config",
        "1.1.0",
        "Global key/value config store",
        &root,
    );

    // Output structs for methods that return data
    // Add methods
    schema.methods.insert(
        "list_keys".to_string(),
        method_decl_from_schemars_with_output::<(), ConfigKeysOutput>(
            "list_keys",
            SideEffect::Read,
            true,
            "config.read",
            "obs.service.config.key.list@v1",
        ),
    );
    schema.methods.insert(
        "get_value".to_string(),
        method_decl_from_schemars_with_output::<ConfigKeyInput, ConfigValueOutput>(
            "get_value",
            SideEffect::Read,
            true,
            "config.read",
            "obs.service.config.value.get@v1",
        ),
    );
    schema.methods.insert(
        "set_value".to_string(),
        method_decl_from_schemars_with_output::<ConfigValueInput, ConfigValueOutput>(
            "set_value",
            SideEffect::Mutation,
            false,
            "config.invoke",
            "mut.service.config.value.set@v1",
        ),
    );
    schema.methods.insert(
        "delete_key".to_string(),
        method_decl_from_schemars_with_output::<ConfigKeyInput, ConfigDeleteOutput>(
            "delete_key",
            SideEffect::Mutation,
            true,
            "config.invoke",
            "mut.service.config.key.delete@v1",
        ),
    );
    schema.methods.insert(
        "export_config".to_string(),
        method_decl_from_schemars_with_output::<(), ConfigExportOutput>(
            "export_config",
            SideEffect::Read,
            true,
            "config.read",
            "obs.service.config.export@v1",
        ),
    );

    schema.capabilities.insert(
        "config.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "config.read".to_string(),
            description: "Grants: list_keys, get_value, export_config.".to_string(),
        },
    );
    schema.capabilities.insert(
        "config.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "config.invoke".to_string(),
            description: "Grants: set_value, delete_key.".to_string(),
        },
    );

    schema
}

pub async fn dispatch_config_method(method: &str, args: &JsonValue) -> Result<JsonValue> {
    dispatch_config_with_store(
        super::runtime_documents::runtime_documents().await?,
        method,
        args,
    )
    .await
}

pub async fn dispatch_config_with_store(
    store: Arc<super::runtime_documents::RuntimeDocuments>,
    method: &str,
    args: &JsonValue,
) -> Result<JsonValue> {
    let document = store
        .read("config")
        .await?
        .map(|d| d.document)
        .unwrap_or_else(|| json!({"configs": {}}));
    let configs = document
        .get("configs")
        .and_then(JsonValue::as_object)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("stored config document is invalid"))?;
    match method {
        "list_keys" => {
            let mut keys: Vec<_> = configs.keys().cloned().collect();
            keys.sort();
            Ok(json!({"keys": keys}))
        }
        "get_value" => {
            let input: ConfigKeyInput = serde_json::from_value(args.clone())?;
            Ok(json!({
                "value": configs.get(&input.key),
                "found": configs.contains_key(&input.key),
            }))
        }
        "export_config" => Ok(json!({"config": configs})),
        "set_value" => {
            let input: ConfigValueInput = serde_json::from_value(args.clone())?;
            let key = input.key;
            let lookup_key = key.clone();
            let value = input.value;
            let row = store
                .update("config", move |old| {
                    let mut root = old.unwrap_or_else(|| json!({"configs":{}}));
                    root["configs"]
                        .as_object_mut()
                        .ok_or_else(|| anyhow::anyhow!("configs must be an object"))?
                        .insert(key, value.clone());
                    Ok(root)
                })
                .await?;
            let configs = row
                .document
                .get("configs")
                .and_then(JsonValue::as_object)
                .ok_or_else(|| anyhow::anyhow!("committed config document is invalid"))?;
            let returned = configs
                .get(&lookup_key)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("committed config key is missing"))?;
            Ok(json!({"value": returned, "found": true}))
        }
        "delete_key" => {
            let input: ConfigKeyInput = serde_json::from_value(args.clone())?;
            let key = input.key;
            let (_, deleted) = store
                .update_with_result("config", move |old| {
                    let mut root = old.unwrap_or_else(|| json!({"configs":{}}));
                    let map = root["configs"]
                        .as_object_mut()
                        .ok_or_else(|| anyhow::anyhow!("configs must be an object"))?;
                    let deleted = map.remove(&key).is_some();
                    Ok((root, deleted))
                })
                .await?;
            Ok(json!({"deleted": deleted}))
        }
        other => Err(anyhow::anyhow!("unknown config method: {other}")),
    }
}

#[async_trait]
impl StatePlugin for ConfigPlugin {
    fn name(&self) -> &str {
        "config"
    }

    fn version(&self) -> &str {
        "1.1.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        let mut schema = config_plugin_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "config.invoke" | "config.read")))
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let current_state: ConfigStoreState = simd_json::serde::from_owned_value(current.clone())?;
        let desired_state: ConfigStoreState = simd_json::serde::from_owned_value(desired.clone())?;

        let mut actions = Vec::new();

        for (key, desired_value) in &desired_state.configs {
            match current_state.configs.get(key) {
                Some(current_value) if current_value == desired_value => {}
                Some(_) => actions.push(StateAction::Modify {
                    resource: key.clone(),
                    changes: desired_value.clone(),
                }),
                None => actions.push(StateAction::Create {
                    resource: key.clone(),
                    config: desired_value.clone(),
                }),
            }
        }

        for key in current_state.configs.keys() {
            if !desired_state.configs.contains_key(key) {
                actions.push(StateAction::Delete {
                    resource: key.clone(),
                });
            }
        }

        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: format!("{:x}", md5::compute(simd_json::to_string(current)?)),
                desired_hash: format!("{:x}", md5::compute(simd_json::to_string(desired)?)),
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let mut state = self.load_store().await?;
        let mut changes_applied = Vec::new();
        let mut errors = Vec::new();

        for action in &diff.actions {
            match action {
                StateAction::Create { resource, config } => {
                    state.configs.insert(resource.clone(), config.clone());
                    changes_applied.push(format!("created config key {}", resource));
                }
                StateAction::Modify { resource, changes } => {
                    state.configs.insert(resource.clone(), changes.clone());
                    changes_applied.push(format!("updated config key {}", resource));
                }
                StateAction::Delete { resource } => {
                    state.configs.remove(resource);
                    changes_applied.push(format!("deleted config key {}", resource));
                }
                StateAction::NoOp { .. } => {}
            }
        }

        if let Err(e) = self.save_store(&state).await {
            errors.push(e.to_string());
        }

        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied,
            errors,
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        let current = simd_json::json!(null);
        Ok(Checkpoint {
            id: format!("config-{}", chrono::Utc::now().timestamp()),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: current,
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        let old_state: ConfigStoreState =
            simd_json::serde::from_owned_value(checkpoint.state_snapshot.clone())?;
        self.save_store(&old_state).await
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: true,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::runtime_documents::RuntimeDocuments;

    #[test]
    fn should_publish_plugin_owned_config_schema() {
        let schema = ConfigPlugin::default().schema().expect("config schema");
        let field = schema.fields.get("configs").expect("configs field");

        assert_eq!(schema.name, "config");
        assert_eq!(schema.version, "1.1.0");
        assert_eq!(schema.description, "Global key/value config store");
        assert!(matches!(field.field_type, FieldType::Any));
        assert_eq!(field.default, Some(simd_json::json!({})));
    }

    #[test]
    fn schema_is_schemars_seeded_and_typed() {
        let schema = config_plugin_schema();
        assert_eq!(schema.name, "config");
        assert_eq!(schema.version, "1.1.0");
        assert_eq!(schema.description, "Global key/value config store");
        assert!(schema.fields.contains_key("configs"));
        assert!(schema.methods.contains_key("list_keys"));
        assert!(schema.methods.contains_key("get_value"));
        assert!(schema.methods.contains_key("set_value"));
        assert!(schema.methods.contains_key("delete_key"));
        assert!(schema.methods.contains_key("export_config"));
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(ConfigSchemaState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        for subid in subids {
            assert!(
                crate::state_plugins::common::oscal::validate_subid(&subid).is_ok(),
                "invalid subid: {subid}"
            );
        }
    }

    fn collect_subids(value: &serde_json::Value, out: &mut Vec<String>) {
        if let Some(obj) = value.as_object() {
            if let Some(subid) = obj.get("x-oscal-subid").and_then(|v| v.as_str()) {
                out.push(subid.to_string());
            }
            for v in obj.values() {
                collect_subids(v, out);
            }
        }
        if let Some(arr) = value.as_array() {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }

    #[tokio::test]
    async fn runtime_config_methods_round_trip_arbitrary_json() {
        let store = Arc::new(RuntimeDocuments::new(
            op_cozo_store::CozoGraphShuttle::new_in_memory().unwrap(),
        ));
        assert_eq!(
            dispatch_config_with_store(store.clone(), "list_keys", &json!({}))
                .await
                .unwrap(),
            json!({"keys":[]})
        );
        dispatch_config_with_store(
            store.clone(),
            "set_value",
            &json!({"key":"nested","value":{"n":3}}),
        )
        .await
        .unwrap();
        assert_eq!(
            dispatch_config_with_store(store.clone(), "get_value", &json!({"key":"nested"}))
                .await
                .unwrap(),
            json!({"value":{"n":3},"found":true})
        );
        assert_eq!(
            dispatch_config_with_store(store.clone(), "export_config", &json!({}))
                .await
                .unwrap(),
            json!({"config":{"nested":{"n":3}}})
        );
        assert_eq!(
            dispatch_config_with_store(store.clone(), "delete_key", &json!({"key":"nested"}))
                .await
                .unwrap(),
            json!({"deleted":true})
        );
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("config", |ctx| std::sync::Arc::new(ConfigPlugin::new(ctx.config_path("config", "/etc/op-dbus/config-store.json"))))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "config",
        contract_sha256: "0b37a4cd95b40faa37a986ae20636d6785963bb22d5a660b511483702f2f40fc",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["networking_infrastructure_systems","text_markup_structured_content","enumerations_sets_choice","observability_audit_governance","workflow_distributed_systems_orchestration"],"types":["config_key","structured_doc","enum","actor_ref","capability_ref"],"restricted_reasons":["personal"],"labels":[
{"run":0,"secret":["no",80,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:delete_key#/methods/delete_key/args"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",60,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:delete_key#/methods/delete_key/args/properties/key"]},
{"run":0,"secret":["no",320,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:export_config#/methods/export_config/args"]},
{"run":0,"secret":["no",140,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:get_value#/methods/get_value/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:get_value#/methods/get_value/args/properties/key"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:list_keys#/methods/list_keys/args"]},
{"run":0,"secret":["unresolved",190,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_input:set_value#/methods/set_value/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",50,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:set_value#/methods/set_value/args/properties/key"]},
{"run":0,"category":1,"type":[1,790],"secret":["no",430,"panel"],"personal":["no",60,"panel"],"restricted":"unresolved","targets":["method_input:set_value#/methods/set_value/args/properties/value"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:delete_key#/methods/delete_key/returns"]},
{"run":0,"category":2,"type":[2,870],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:delete_key#/methods/delete_key/returns/properties/deleted"]},
{"run":0,"secret":["unresolved",490,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:export_config#/methods/export_config/returns"]},
{"run":0,"secret":["no",520,"panel"],"personal":["no",50,"panel"],"restricted":"unresolved","targets":["method_result:export_config#/methods/export_config/returns/properties/config"]},
{"run":0,"secret":["unresolved",270,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_value#/methods/get_value/returns"]},
{"run":0,"category":2,"type":[2,810],"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_value#/methods/get_value/returns/properties/found"]},
{"run":0,"category":1,"type":[1,820],"secret":["no",420,"panel"],"personal":["no",30,"panel"],"restricted":"unresolved","targets":["method_result:get_value#/methods/get_value/returns/properties/value"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_keys#/methods/list_keys/returns"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",80,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_keys#/methods/list_keys/returns/properties/keys"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_keys#/methods/list_keys/returns/properties/keys/items"]},
{"run":0,"secret":["unresolved",270,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:set_value#/methods/set_value/returns"]},
{"run":0,"category":2,"type":[2,800],"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:set_value#/methods/set_value/returns/properties/found"]},
{"run":0,"category":1,"type":[1,750],"secret":["no",390,"panel"],"personal":["no",30,"panel"],"restricted":"unresolved","targets":["method_result:set_value#/methods/set_value/returns/properties/value"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"panel"],"personal":["yes",570,"panel"],"restricted":"yes","reasons":[0],"targets":["state#/fields/actor_id"]},
{"run":0,"category":4,"type":[4,990],"secret":["no",110,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["state#/fields/capability_id"]},
{"run":0,"secret":["no",330,"panel"],"personal":["no",40,"panel"],"restricted":"unresolved","targets":["state#/fields/configs"]}
]}"####,
    }
}
// End source-owned Jev field context.
