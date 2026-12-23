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
        annotations_json: r####"{
"group#e89881b28048a033852dac94199df04039b86a10405f9203efd352f803f1b00a":{"direct_pii":"unresolved","domain":"audit","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_1930","chunk_sha256":"b0d15aa37688f5e77d240cfc8751d9b60914a59df644b4e00d9c64e58601aa9a","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"e89881b28048a033852dac94199df04039b86a10405f9203efd352f803f1b00a","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#c2034ff60543b663438ca0f1ff0aa1b0c1e83a96df48b0af6e3b53bf687213f6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"c2034ff60543b663438ca0f1ff0aa1b0c1e83a96df48b0af6e3b53bf687213f6","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#9ede322bbd50d02f5f029ecdf39afa4929f05010844389a18528dab12307e612":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ede322bbd50d02f5f029ecdf39afa4929f05010844389a18528dab12307e612","unstructured":"yes","targets":["state#/fields/configs"]},
"group#e33a675b163326310046d3c0037743d8ab8d9bf73d9861ee52378fcefc181d3a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e33a675b163326310046d3c0037743d8ab8d9bf73d9861ee52378fcefc181d3a","unstructured":"yes","targets":["method_input:delete_key#/methods/delete_key/args"]},
"group#17cfc2d8310a66a61293e4d0330ca276b3338438445108f8f104440e896ba8fb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17cfc2d8310a66a61293e4d0330ca276b3338438445108f8f104440e896ba8fb","unstructured":"yes","targets":["method_input:delete_key#/methods/delete_key/args/properties/key"]},
"group#82167ed68bda0e67f22e3a97150bf5b247c69da3d10a67f7ed40779a21cffd99":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82167ed68bda0e67f22e3a97150bf5b247c69da3d10a67f7ed40779a21cffd99","unstructured":"yes","targets":["method_result:delete_key#/methods/delete_key/returns"]},
"group#d13e231938112484c890347c4fb0e50e6d6fa65bf5ab73f23be8b49e1d783b3b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d13e231938112484c890347c4fb0e50e6d6fa65bf5ab73f23be8b49e1d783b3b","unstructured":"no","targets":["method_result:delete_key#/methods/delete_key/returns/properties/deleted"]},
"group#563d772f520dc3d97cad40f76ced208963556c1a84e96ff900c653477008528b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"563d772f520dc3d97cad40f76ced208963556c1a84e96ff900c653477008528b","unstructured":"no","targets":["method_input:export_config#/methods/export_config/args"]},
"group#bbfa291b170fc604a61f2b0efc2eca1b4e1425f04705707e481df400f2d24ecf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbfa291b170fc604a61f2b0efc2eca1b4e1425f04705707e481df400f2d24ecf","unstructured":"yes","targets":["method_result:export_config#/methods/export_config/returns"]},
"group#2de13859d66cba64f61aed6fa708ae92477488d1c1b29f2db13d0cacbd882d01":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2de13859d66cba64f61aed6fa708ae92477488d1c1b29f2db13d0cacbd882d01","unstructured":"yes","targets":["method_result:export_config#/methods/export_config/returns/properties/config"]},
"group#e6f10bc9dba609d177c67ff83108bff6d64ef0b3ce86bcf6ff95130ebb207c2c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6f10bc9dba609d177c67ff83108bff6d64ef0b3ce86bcf6ff95130ebb207c2c","unstructured":"yes","targets":["method_input:get_value#/methods/get_value/args"]},
"group#0ace5fa7bf5630909b7a8881a0ba0607b116830e82bfbe705e7b5ec20b383555":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ace5fa7bf5630909b7a8881a0ba0607b116830e82bfbe705e7b5ec20b383555","unstructured":"yes","targets":["method_input:get_value#/methods/get_value/args/properties/key"]},
"group#43b0fe5dd387a953155cc5f3701e0eba506165bf50bb1afb74b1a79a50d2ea50":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"43b0fe5dd387a953155cc5f3701e0eba506165bf50bb1afb74b1a79a50d2ea50","unstructured":"yes","targets":["method_result:get_value#/methods/get_value/returns"]},
"group#625da1cc6458fa8bf36d4ed77c81fd1e6fc01394f05d67cd84ac2aaa315f0f17":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"625da1cc6458fa8bf36d4ed77c81fd1e6fc01394f05d67cd84ac2aaa315f0f17","unstructured":"no","targets":["method_result:get_value#/methods/get_value/returns/properties/found"]},
"group#9d87ab563c3bb904302be1f48846309ccdc0260df2c36a6ce26445d885b2e348":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d87ab563c3bb904302be1f48846309ccdc0260df2c36a6ce26445d885b2e348","unstructured":"yes","targets":["method_result:get_value#/methods/get_value/returns/properties/value"]},
"group#345ce4617d4e8014c24f28f3e2776fd90dbf8e0a16a01d7adca315a0e1cd4394":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"345ce4617d4e8014c24f28f3e2776fd90dbf8e0a16a01d7adca315a0e1cd4394","unstructured":"no","targets":["method_input:list_keys#/methods/list_keys/args"]},
"group#670771b6a817a76a1dbdcb252a18b3adc86d6b418d4005da223e1d1f3b4d91a4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"670771b6a817a76a1dbdcb252a18b3adc86d6b418d4005da223e1d1f3b4d91a4","unstructured":"yes","targets":["method_result:list_keys#/methods/list_keys/returns"]},
"group#ad3a301dd59b4beb3ede7b85be4637e58e86b89e661f4b88774161c4911ecc88":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11592","chunk_sha256":"f19153629468a1907ca3f19f6c200a4e94f9785ac6945f799a8f995f1d6cc9d1","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"ad3a301dd59b4beb3ede7b85be4637e58e86b89e661f4b88774161c4911ecc88","unstructured":"yes","targets":["method_result:list_keys#/methods/list_keys/returns/properties/keys"]},
"group#936df41004b234bc243d5427324afe02135eed17a108809c0ec70757c8be24cc":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11678","chunk_sha256":"87c538bf32d3ffb6f5bb74609fe959bbddbbcca22dd8f45caa1b522ef7a75db4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"936df41004b234bc243d5427324afe02135eed17a108809c0ec70757c8be24cc","unstructured":"yes","targets":["method_result:list_keys#/methods/list_keys/returns/properties/keys/items"]},
"group#6325e457d6cff80589687443c55ef3d42b78f56d0ae4809079600341a2e635ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6325e457d6cff80589687443c55ef3d42b78f56d0ae4809079600341a2e635ad","unstructured":"yes","targets":["method_input:set_value#/methods/set_value/args"]},
"group#5793bccf976214634e3098c856cf82c86da1a0c3c2b53334b971aa42b0436495":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_1280","chunk_sha256":"529262db32fe0c81b8cdd277f369c2eb34748150e099d3d28d181d9042bfcade","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5793bccf976214634e3098c856cf82c86da1a0c3c2b53334b971aa42b0436495","unstructured":"yes","targets":["method_input:set_value#/methods/set_value/args/properties/key"]},
"group#79f117cfafdf7674dea2c212b0c064dfdf02f67b0efc57c909490fbfcac43d08":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79f117cfafdf7674dea2c212b0c064dfdf02f67b0efc57c909490fbfcac43d08","unstructured":"yes","targets":["method_input:set_value#/methods/set_value/args/properties/value"]},
"group#aed114196885d2f2d5e9e21069b3a71864daf610ce2081856ed8409d104d195d":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_30","chunk_sha256":"45ae2d71bf96df26252eff00fa70f27bbc686716cdd6406b7651f91bb0880c63","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"aed114196885d2f2d5e9e21069b3a71864daf610ce2081856ed8409d104d195d","unstructured":"yes","targets":["method_result:set_value#/methods/set_value/returns"]},
"group#6151931e7d1fb87a2146440b534d1e0abb26fa125d4f91c03e621254a500e544":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f01aaaa3b3d3169ccfc36bd7_structured-v3_2","chunk_sha256":"c91db731d0e3625270c08e6a4dbae12a68ba2b123e0236d9f8055566e62c0c2e","source_sha256":"ddd35dfeed2c34210ea7e8fd270b61db9b4f7c5a2072be8fefaddb80db523a75","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/final-outputs/compliance-posture.md","version_id":"ver_f01aaaa3b3d3169ccfc36bd7"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"6151931e7d1fb87a2146440b534d1e0abb26fa125d4f91c03e621254a500e544","unstructured":"no","targets":["method_result:set_value#/methods/set_value/returns/properties/found"]},
"group#7391b2272d4747b93798bbaae2b03e24e769d89a36b2f054fb1474499014f00e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"7391b2272d4747b93798bbaae2b03e24e769d89a36b2f054fb1474499014f00e","unstructured":"yes","targets":["method_result:set_value#/methods/set_value/returns/properties/value"]}
}"####,
    }
}
// End source-owned Jev field context.
