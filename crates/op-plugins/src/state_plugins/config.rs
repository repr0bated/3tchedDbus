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
"group#3d1dd93e1a0f7809cebfcba0f624b08710c4bc5245855f7fab75810bdc789ff6":{"direct_pii":"unresolved","domain":"audit","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_1930","chunk_sha256":"b0d15aa37688f5e77d240cfc8751d9b60914a59df644b4e00d9c64e58601aa9a","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"identity_access","pii":[1310,540]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"3d1dd93e1a0f7809cebfcba0f624b08710c4bc5245855f7fab75810bdc789ff6","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#84b6adb433d58d4fdc115e093e08219cdeaebec79183ec00e71be5c21f0db91d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[30,980],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"84b6adb433d58d4fdc115e093e08219cdeaebec79183ec00e71be5c21f0db91d","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#143c02a07cbf053dfcfaaca7465e7ba3736cc4d4e7189964905889382759e1f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[150,850],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"143c02a07cbf053dfcfaaca7465e7ba3736cc4d4e7189964905889382759e1f6","unstructured":"yes","targets":["state#/fields/configs"]},
"group#706dbdeee415c6a04c688efa4fcf74257e586625ef9ef322289c348e7b9683d9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[50,960],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"706dbdeee415c6a04c688efa4fcf74257e586625ef9ef322289c348e7b9683d9","unstructured":"yes","targets":["method_input:delete_key#/methods/delete_key/args"]},
"group#3095a64e440ee1c3fd86a426399a55a16f3af1f536dd6d201bb9744efe89aa1f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[30,970],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3095a64e440ee1c3fd86a426399a55a16f3af1f536dd6d201bb9744efe89aa1f","unstructured":"yes","targets":["method_input:delete_key#/methods/delete_key/args/properties/key"]},
"group#7496ffe44469802981d1caa55a1cbd2449a25cf2d103498a41f852e26515ac2d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[30,970],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7496ffe44469802981d1caa55a1cbd2449a25cf2d103498a41f852e26515ac2d","unstructured":"yes","targets":["method_result:delete_key#/methods/delete_key/returns"]},
"group#e253ea8f0a4c5d28cdb147c83d0799ec9c4c601a5f13f7a168d0fa7008cbb949":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e253ea8f0a4c5d28cdb147c83d0799ec9c4c601a5f13f7a168d0fa7008cbb949","unstructured":"no","targets":["method_result:delete_key#/methods/delete_key/returns/properties/deleted"]},
"group#2489e0e09bf5921785090881995cbb78c13027f82cd4bc011bbf49b209529d48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[20,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2489e0e09bf5921785090881995cbb78c13027f82cd4bc011bbf49b209529d48","unstructured":"no","targets":["method_input:export_config#/methods/export_config/args"]},
"group#2dae1d221a408344409abdfe1d0571ce7e3a5a954cf693be9ffc50dc0775475f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[80,920],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2dae1d221a408344409abdfe1d0571ce7e3a5a954cf693be9ffc50dc0775475f","unstructured":"yes","targets":["method_result:export_config#/methods/export_config/returns"]},
"group#2c366f827de39a303eb10ae192c5deb99a65c8ee257d0ddd4c242902c8f2b81f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[140,860],"pii":[350,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2c366f827de39a303eb10ae192c5deb99a65c8ee257d0ddd4c242902c8f2b81f","unstructured":"yes","targets":["method_result:export_config#/methods/export_config/returns/properties/config"]},
"group#1136d6446e2e02755c59a726661928dde55997663a32827b848a1aee290f51eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[40,960],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1136d6446e2e02755c59a726661928dde55997663a32827b848a1aee290f51eb","unstructured":"yes","targets":["method_input:get_value#/methods/get_value/args"]},
"group#fa22ebfcedf6bf365cbab24964665cba1cb600ce0a446bb2361a22d1d5236fc5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[40,960],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa22ebfcedf6bf365cbab24964665cba1cb600ce0a446bb2361a22d1d5236fc5","unstructured":"yes","targets":["method_input:get_value#/methods/get_value/args/properties/key"]},
"group#77feda638f602bc6239508b28a4c876ec8c63d2db7f4682c4a355216fbc78d34":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[40,960],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"77feda638f602bc6239508b28a4c876ec8c63d2db7f4682c4a355216fbc78d34","unstructured":"yes","targets":["method_result:get_value#/methods/get_value/returns"]},
"group#1cdc859bbe09c2c528aec55b94b7bfad9a88549f9d146d8d50f90439e93a0ef1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1cdc859bbe09c2c528aec55b94b7bfad9a88549f9d146d8d50f90439e93a0ef1","unstructured":"no","targets":["method_result:get_value#/methods/get_value/returns/properties/found"]},
"group#b4d7d2440aca3f50ee3d53630b5052e41ca68125b5543e14504cc9d2eb4b6d08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"arbitrary_content","ip":[80,920],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4d7d2440aca3f50ee3d53630b5052e41ca68125b5543e14504cc9d2eb4b6d08","unstructured":"yes","targets":["method_result:get_value#/methods/get_value/returns/properties/value"]},
"group#a75d20c900c2c6b2aa33b5461838b8336b4fadb658b024eb64ec8afe7bc774cb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[30,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a75d20c900c2c6b2aa33b5461838b8336b4fadb658b024eb64ec8afe7bc774cb","unstructured":"no","targets":["method_input:list_keys#/methods/list_keys/args"]},
"group#40ffe696bf4f7bd8ed754be060dde3e715c6b3877c6946633ee0b7d296330aa1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[40,970],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"40ffe696bf4f7bd8ed754be060dde3e715c6b3877c6946633ee0b7d296330aa1","unstructured":"yes","targets":["method_result:list_keys#/methods/list_keys/returns"]},
"group#ad3a301dd59b4beb3ede7b85be4637e58e86b89e661f4b88774161c4911ecc88":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11592","chunk_sha256":"f19153629468a1907ca3f19f6c200a4e94f9785ac6945f799a8f995f1d6cc9d1","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"ad3a301dd59b4beb3ede7b85be4637e58e86b89e661f4b88774161c4911ecc88","unstructured":"yes","targets":["method_result:list_keys#/methods/list_keys/returns/properties/keys"]},
"group#702d2c1e90b962d79baa3c0d0e7e3354e9c7cc2a10fa8e1203a7fbdf99a490b7":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11678","chunk_sha256":"87c538bf32d3ffb6f5bb74609fe959bbddbbcca22dd8f45caa1b522ef7a75db4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":660,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"702d2c1e90b962d79baa3c0d0e7e3354e9c7cc2a10fa8e1203a7fbdf99a490b7","unstructured":"yes","targets":["method_result:list_keys#/methods/list_keys/returns/properties/keys/items"]},
"group#41dd6e29298ed8bab74e6363170c41283276c83cb7c56dc78f552f54bf1d133c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[60,940],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"41dd6e29298ed8bab74e6363170c41283276c83cb7c56dc78f552f54bf1d133c","unstructured":"yes","targets":["method_input:set_value#/methods/set_value/args"]},
"group#d7174c6a4ddc956eeaa50e82df396839ec8337b935ab6b2a6f964f402dfe4900":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_1280","chunk_sha256":"529262db32fe0c81b8cdd277f369c2eb34748150e099d3d28d181d9042bfcade","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":520,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d7174c6a4ddc956eeaa50e82df396839ec8337b935ab6b2a6f964f402dfe4900","unstructured":"yes","targets":["method_input:set_value#/methods/set_value/args/properties/key"]},
"group#6639f536fedd992c87eb48fb77923a334b1b4f025718239869e34a8a91dcf262":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"arbitrary_content","ip":[80,920],"pii":[390,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6639f536fedd992c87eb48fb77923a334b1b4f025718239869e34a8a91dcf262","unstructured":"yes","targets":["method_input:set_value#/methods/set_value/args/properties/value"]},
"group#aed114196885d2f2d5e9e21069b3a71864daf610ce2081856ed8409d104d195d":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_30","chunk_sha256":"45ae2d71bf96df26252eff00fa70f27bbc686716cdd6406b7651f91bb0880c63","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"aed114196885d2f2d5e9e21069b3a71864daf610ce2081856ed8409d104d195d","unstructured":"yes","targets":["method_result:set_value#/methods/set_value/returns"]},
"group#6151931e7d1fb87a2146440b534d1e0abb26fa125d4f91c03e621254a500e544":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f01aaaa3b3d3169ccfc36bd7_structured-v3_2","chunk_sha256":"c91db731d0e3625270c08e6a4dbae12a68ba2b123e0236d9f8055566e62c0c2e","source_sha256":"ddd35dfeed2c34210ea7e8fd270b61db9b4f7c5a2072be8fefaddb80db523a75","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/final-outputs/compliance-posture.md","version_id":"ver_f01aaaa3b3d3169ccfc36bd7"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"6151931e7d1fb87a2146440b534d1e0abb26fa125d4f91c03e621254a500e544","unstructured":"no","targets":["method_result:set_value#/methods/set_value/returns/properties/found"]},
"group#339df40ab66ea1b6f36a8f8eefd7debbb9c9b6c5d207fc0639fda714e946dfe4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"arbitrary_content","ip":[60,940],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"339df40ab66ea1b6f36a8f8eefd7debbb9c9b6c5d207fc0639fda714e946dfe4","unstructured":"yes","targets":["method_result:set_value#/methods/set_value/returns/properties/value"]}
}"####,
    }
}
// End source-owned Jev field context.
