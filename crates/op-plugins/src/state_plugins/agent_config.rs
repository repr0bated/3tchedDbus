use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::collections::HashMap;
use std::sync::Arc;

/// Agent configuration plugin state schema.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.agent-config.schema@v1"))]
#[schemars(extend("x-oscal-category" = "agents"))]
pub struct AgentConfigState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[30,970],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1344e020504ae2bf474a4121219c7d865967a8f53e61d1f33db40ccb6b0d845","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// List of agent configurations.
    #[serde(default)]
    #[schemars(
        description = "List of agent configurations",
        extend("x-oscal-subid" = "exp.software.plugin.agent-config.agents.render@v1")
    )]
    pub agents: Vec<AgentConfig>,
}

/// Individual agent configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentConfig {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[30,970],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf4d3f13fbe3000c33e0915ba5d9a974852f5ceb73af6a499cbdb9d3f913c895","st":[57,720,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Agent name.
    #[schemars(
        description = "Agent name",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.name.render@v1")
    )]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[10,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c6c521ea7274965095a5570162de835bcb96e14497f9fca3286d90f2a6507b1","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the agent is enabled.
    #[schemars(
        description = "Whether the agent is enabled",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.enabled.render@v1")
    )]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[40,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b323fb6c023b8c05fc04db66cfc1359e19f1ac821b87df4811c738685ec1a8ae","st":[57,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Default model override.
    #[schemars(
        description = "Default model override",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.model.render@v1")
    )]
    pub model: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1cc0f2b67b32316dc89beb6c8752669e8418bf79b8f8849b9e8d4f60dafc0896","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Enabled tool names.
    #[serde(default)]
    #[schemars(
        description = "Enabled tool names",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.tools.render@v1")
    )]
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentNameInput {
    pub name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UpdateConfigInput {
    pub config: AgentConfig,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RegisterToolInput {
    pub name: String,
    pub tool: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentConfigOutput {
    pub config: Option<AgentConfig>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentToolsOutput {
    pub tools: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentMutationOutput {
    pub config: AgentConfig,
    pub revision: u64,
}

pub struct AgentConfigPlugin;

impl Default for AgentConfigPlugin {
    fn default() -> Self {
        Self
    }
}

impl AgentConfigPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for AgentConfigPlugin {
    fn name(&self) -> &str {
        "agent_config"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(
            agent_config_schema()
                .subsidiary(|capability| matches!(capability, "agent.invoke" | "agent.read")),
        )
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "unknown".to_string(),
                desired_hash: "unknown".to_string(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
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

/// Canonical `agent_config` schema, derived from the structs via schemars.
pub fn agent_config_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(AgentConfigState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "agent_config",
        "2.0.0",
        "Agent configuration and tool assignments",
        &root,
    );

    // Add methods
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    schema.methods.insert(
        "get_config".to_string(),
        method_decl_from_schemars_with_output::<AgentNameInput, AgentConfigOutput>(
            "get_config",
            SideEffect::Read,
            true,
            "agent.read",
            "obs.service.agent.config.get@v1",
        ),
    );
    schema.methods.insert(
        "update_config".to_string(),
        method_decl_from_schemars_with_output::<UpdateConfigInput, AgentMutationOutput>(
            "update_config",
            SideEffect::Mutation,
            false,
            "agent.invoke",
            "mut.service.agent.config.update@v1",
        ),
    );
    schema.methods.insert(
        "list_tools".to_string(),
        method_decl_from_schemars_with_output::<AgentNameInput, AgentToolsOutput>(
            "list_tools",
            SideEffect::Read,
            true,
            "agent.read",
            "obs.service.agent.tool.list@v1",
        ),
    );
    schema.methods.insert(
        "register_tool".to_string(),
        method_decl_from_schemars_with_output::<RegisterToolInput, AgentMutationOutput>(
            "register_tool",
            SideEffect::Mutation,
            false,
            "agent.invoke",
            "mut.service.agent.tool.register@v1",
        ),
    );
    schema.methods.insert(
        "reset_config".to_string(),
        method_decl_from_schemars_with_output::<AgentNameInput, AgentMutationOutput>(
            "reset_config",
            SideEffect::Mutation,
            true,
            "agent.invoke",
            "mut.service.agent.config.reset@v1",
        ),
    );

    schema.capabilities.insert(
        "agent.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "agent.read".to_string(),
            description: "Grants: get_config, list_tools.".to_string(),
        },
    );
    schema.capabilities.insert(
        "agent.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "agent.invoke".to_string(),
            description: "Grants: update_config, register_tool, reset_config.".to_string(),
        },
    );

    schema
}

fn valid_name(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.chars().any(|c| c.is_control()) {
        anyhow::bail!("agent name/tool must be non-empty and contain no control characters")
    }
    Ok(value.to_string())
}

fn decode_agents(document: Option<serde_json::Value>) -> Result<Vec<AgentConfig>> {
    let document = document.unwrap_or_else(|| serde_json::json!({"agents": []}));
    serde_json::from_value(
        document
            .get("agents")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("agent_config document is missing agents"))?,
    )
    .map_err(Into::into)
}

pub async fn dispatch_agent_config_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    dispatch_agent_config_with_store(
        super::runtime_documents::runtime_documents().await?,
        method,
        args,
    )
    .await
}

pub async fn dispatch_agent_config_with_store(
    store: Arc<super::runtime_documents::RuntimeDocuments>,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let current = store
        .read("agent_config")
        .await?
        .map(|d| d.document)
        .unwrap_or_else(|| serde_json::json!({"agents": []}));
    let agents = decode_agents(Some(current))?;
    match method {
        "get_config" => {
            let i: AgentNameInput = serde_json::from_value(args.clone())?;
            let name = valid_name(&i.name)?;
            Ok(serde_json::json!({"config": agents.iter().find(|a| a.name==name)}))
        }
        "list_tools" => {
            let i: AgentNameInput = serde_json::from_value(args.clone())?;
            let name = valid_name(&i.name)?;
            let config = agents
                .iter()
                .find(|a| a.name == name)
                .ok_or_else(|| anyhow::anyhow!("unknown agent '{name}'"))?;
            Ok(serde_json::json!({"tools":config.tools}))
        }
        "update_config" => {
            let i: UpdateConfigInput = serde_json::from_value(args.clone())?;
            let mut config = i.config;
            config.name = valid_name(&config.name)?;
            let lookup_name = config.name.clone();
            config.tools = config
                .tools
                .into_iter()
                .map(|t| valid_name(&t))
                .collect::<Result<Vec<_>>>()?;
            config.tools.sort();
            config.tools.dedup();
            let row = store
                .update("agent_config", move |old| {
                    let mut list = decode_agents(old)?;
                    if let Some(a) = list.iter_mut().find(|a| a.name == config.name) {
                        *a = config.clone()
                    } else {
                        list.push(config.clone())
                    };
                    Ok(serde_json::json!({"agents":list}))
                })
                .await?;
            let committed = decode_agents(Some(row.document))?
                .into_iter()
                .find(|a| a.name == lookup_name)
                .context("committed agent config missing")?;
            Ok(serde_json::to_value(AgentMutationOutput {
                config: committed,
                revision: row.revision,
            })?)
        }
        "register_tool" => {
            let i: RegisterToolInput = serde_json::from_value(args.clone())?;
            let name = valid_name(&i.name)?;
            let tool = valid_name(&i.tool)?;
            let lookup_name = name.clone();
            let row = store
                .update("agent_config", move |old| {
                    let mut list = decode_agents(old)?;
                    let a = list
                        .iter_mut()
                        .find(|a| a.name == name)
                        .ok_or_else(|| anyhow::anyhow!("unknown agent '{name}'"))?;
                    if !a.tools.contains(&tool) {
                        a.tools.push(tool.clone());
                        a.tools.sort();
                    }
                    Ok(serde_json::json!({"agents":list}))
                })
                .await?;
            let config = decode_agents(Some(row.document))?
                .into_iter()
                .find(|a| a.name == lookup_name)
                .context("committed agent config missing")?;
            Ok(serde_json::to_value(AgentMutationOutput {
                config,
                revision: row.revision,
            })?)
        }
        "reset_config" => {
            let i: AgentNameInput = serde_json::from_value(args.clone())?;
            let name = valid_name(&i.name)?;
            let lookup_name = name.clone();
            let row = store
                .update("agent_config", move |old| {
                    let mut list = decode_agents(old)?;
                    let a = list
                        .iter_mut()
                        .find(|a| a.name == name)
                        .ok_or_else(|| anyhow::anyhow!("unknown agent '{name}'"))?;
                    a.enabled = false;
                    a.model = None;
                    a.tools.clear();
                    Ok(serde_json::json!({"agents":list}))
                })
                .await?;
            let config = decode_agents(Some(row.document))?
                .into_iter()
                .find(|a| a.name == lookup_name)
                .context("committed agent config missing")?;
            Ok(serde_json::to_value(AgentMutationOutput {
                config,
                revision: row.revision,
            })?)
        }
        other => anyhow::bail!("unknown agent_config method: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;
    use crate::state_plugins::runtime_documents::RuntimeDocuments;

    #[test]
    fn schema_is_schemars_seeded_and_typed() {
        let schema = agent_config_schema();
        assert_eq!(schema.name, "agent_config");
        assert_eq!(schema.version, "2.0.0");
        assert_eq!(
            schema.description,
            "Agent configuration and tool assignments"
        );
        assert!(schema.fields.contains_key("agents"));
        assert!(schema.methods.contains_key("get_config"));
        assert!(schema.methods.contains_key("update_config"));
        assert!(schema.methods.contains_key("list_tools"));
        assert!(schema.methods.contains_key("register_tool"));
        assert!(schema.methods.contains_key("reset_config"));
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(AgentConfigState)).unwrap();
        let mut stack = vec![&raw];
        while let Some(node) = stack.pop() {
            if let Some(subid) = node.get("x-oscal-subid").and_then(|v| v.as_str()) {
                validate_subid(subid).expect("invalid subid");
            }
            if let Some(props) = node.get("properties").and_then(|v| v.as_object()) {
                for (_, v) in props {
                    stack.push(v);
                }
            }
            if let Some(defs) = node
                .get("$defs")
                .or_else(|| node.get("definitions"))
                .and_then(|v| v.as_object())
            {
                for (_, v) in defs {
                    stack.push(v);
                }
            }
        }
    }

    #[tokio::test]
    async fn runtime_agent_methods_round_trip_and_reject_unknown() {
        let store = Arc::new(RuntimeDocuments::new(
            op_cozo_store::CozoGraphShuttle::new_in_memory().unwrap(),
        ));
        let cfg = serde_json::json!({"config":{"name":"builder","enabled":true,"model":"m1","tools":["search","search"]}});
        dispatch_agent_config_with_store(store.clone(), "update_config", &cfg)
            .await
            .unwrap();
        assert_eq!(
            dispatch_agent_config_with_store(
                store.clone(),
                "list_tools",
                &serde_json::json!({"name":"builder"})
            )
            .await
            .unwrap()["tools"],
            serde_json::json!(["search"])
        );
        dispatch_agent_config_with_store(
            store.clone(),
            "register_tool",
            &serde_json::json!({"name":"builder","tool":"write"}),
        )
        .await
        .unwrap();
        dispatch_agent_config_with_store(
            store.clone(),
            "reset_config",
            &serde_json::json!({"name":"builder"}),
        )
        .await
        .unwrap();
        assert_eq!(
            dispatch_agent_config_with_store(
                store.clone(),
                "get_config",
                &serde_json::json!({"name":"builder"})
            )
            .await
            .unwrap()["config"]["enabled"],
            false
        );
        assert!(
            dispatch_agent_config_with_store(
                store,
                "list_tools",
                &serde_json::json!({"name":"missing"})
            )
            .await
            .is_err()
        );
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("agent_config", |_ctx| std::sync::Arc::new(AgentConfigPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "agent_config",
        contract_sha256: "f4cdb64fb6118b70a0313f668ff31f89f29ff6381b074b4e641350740fbc7931",
        annotations_json: r####"{
"group#b1344e020504ae2bf474a4121219c7d865967a8f53e61d1f33db40ccb6b0d845":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[30,970],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1344e020504ae2bf474a4121219c7d865967a8f53e61d1f33db40ccb6b0d845","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/agents"]},
"group#bf4d3f13fbe3000c33e0915ba5d9a974852f5ceb73af6a499cbdb9d3f913c895":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[30,970],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf4d3f13fbe3000c33e0915ba5d9a974852f5ceb73af6a499cbdb9d3f913c895","st":[57,720,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/name","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/name","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/name","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/name","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/name","state#/fields/agents/field_type/array/object/name"]},
"group#4c6c521ea7274965095a5570162de835bcb96e14497f9fca3286d90f2a6507b1":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[10,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c6c521ea7274965095a5570162de835bcb96e14497f9fca3286d90f2a6507b1","st":[1,1000,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/enabled","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/enabled","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/enabled","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/enabled","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/enabled","state#/fields/agents/field_type/array/object/enabled"]},
"group#b323fb6c023b8c05fc04db66cfc1359e19f1ac821b87df4811c738685ec1a8ae":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[40,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b323fb6c023b8c05fc04db66cfc1359e19f1ac821b87df4811c738685ec1a8ae","st":[57,600,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/model","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/model","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/model","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/model","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/model","state#/fields/agents/field_type/array/object/model"]},
"group#1cc0f2b67b32316dc89beb6c8752669e8418bf79b8f8849b9e8d4f60dafc0896":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1cc0f2b67b32316dc89beb6c8752669e8418bf79b8f8849b9e8d4f60dafc0896","st":[3,960,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/tools","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/tools","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/tools","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/tools","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/tools","state#/fields/agents/field_type/array/object/tools"]},
"group#62565b17260fa455d11c2dee50741ccd39704b1be6757a1497028cdb85ee1fde":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"62565b17260fa455d11c2dee50741ccd39704b1be6757a1497028cdb85ee1fde","st":[3,760,3],"unstructured":"yes","targets":["state#/fields/agents/field_type/array"]},
"group#475846c2b94c713ffc9c818444c8a1844a123153848a384df26ba85e1d96fa7b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"475846c2b94c713ffc9c818444c8a1844a123153848a384df26ba85e1d96fa7b","st":[57,460,3],"unstructured":"yes","targets":["state#/fields/agents/field_type/array/object/tools/field_type/array"]},
"group#4e97de9264a9ced921a208c3f7655c25fe6805f93fcf43ae628d74439f5d87cf":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e97de9264a9ced921a208c3f7655c25fe6805f93fcf43ae628d74439f5d87cf","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args"]},
"group#5fcc1694694bb97a8884be4b5303961d0c1ee1ee9db962869f36269e96bfc0c7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[20,980],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fcc1694694bb97a8884be4b5303961d0c1ee1ee9db962869f36269e96bfc0c7","st":[57,500,3],"unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args/properties/name"]},
"group#29fdfff52055e0a653e9ecb3ebb473a466d6de8c11891c6edf2297cf262d6145":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[30,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29fdfff52055e0a653e9ecb3ebb473a466d6de8c11891c6edf2297cf262d6145","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#8cba46530cf9301231c0fa4cfeab463c4279aadf317a8b39442b84c37247e340":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8cba46530cf9301231c0fa4cfeab463c4279aadf317a8b39442b84c37247e340","st":[65,990,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig"]},
"group#b1787c3e599286c1839082569b6a94f3a22158b0a0c59bc6d339826f911b5caf":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1787c3e599286c1839082569b6a94f3a22158b0a0c59bc6d339826f911b5caf","st":[57,430,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/tools/items","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/tools/items","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/tools/items","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/tools/items","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/tools/items"]},
"group#9d4d2cc675fbadda087423bfc742281a07a9a71779823678d282466734442c98":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[70,940],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9d4d2cc675fbadda087423bfc742281a07a9a71779823678d282466734442c98","st":[65,860,3],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#1b28dd066b506a394c1fee1213877201e15507424a77577d8e1b602d68079984":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[50,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b28dd066b506a394c1fee1213877201e15507424a77577d8e1b602d68079984","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/0"]},
"group#68c03c70c6f10045af832eb317721cea0104623c2063a4076a0aaaec448f1886":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68c03c70c6f10045af832eb317721cea0104623c2063a4076a0aaaec448f1886","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/1"]},
"group#ba5840dfcf2bc5ded6482900d6a2cf1489ae6af3bfdf14c971ef699ec1dd0960":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba5840dfcf2bc5ded6482900d6a2cf1489ae6af3bfdf14c971ef699ec1dd0960","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_tools#/methods/list_tools/args"]},
"group#8ebe17593b2a89b226ce5fafdb0c353ea42ad743b49808d20fddd2d410609475":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[30,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ebe17593b2a89b226ce5fafdb0c353ea42ad743b49808d20fddd2d410609475","st":[57,490,3],"unstructured":"yes","targets":["method_input:list_tools#/methods/list_tools/args/properties/name"]},
"group#35f26640cf00aa0d040f4d2c5bbdde09ee3e7de0cb11636ca73da781b161a794":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"35f26640cf00aa0d040f4d2c5bbdde09ee3e7de0cb11636ca73da781b161a794","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns"]},
"group#0ee3f646b063b22da03ad12301e4b5d719d9c3f1f0ca95a6c09014518e7cfe0b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[40,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0ee3f646b063b22da03ad12301e4b5d719d9c3f1f0ca95a6c09014518e7cfe0b","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools"]},
"group#992e6c7cc98c834ee81a5135574be7fb7ce6cdea8a29ad3cb07b2dd41c9f46c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"992e6c7cc98c834ee81a5135574be7fb7ce6cdea8a29ad3cb07b2dd41c9f46c4","st":[66,400,3],"unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools/items"]},
"group#e96dbb31ecfa59602aa3c44257be67af41c4b943117db9fc036176b2e045cd73":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e96dbb31ecfa59602aa3c44257be67af41c4b943117db9fc036176b2e045cd73","st":[65,1000,2],"unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args"]},
"group#3f3872e65fc7958f023eddd48144f0ff02d4db20ea5e0fdcfb52a05b0219ad50":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[40,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3f3872e65fc7958f023eddd48144f0ff02d4db20ea5e0fdcfb52a05b0219ad50","st":[57,620,3],"unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args/properties/name"]},
"group#ea6493dd8835fda456f04676f1ccf7ae6464125d9462f75f47adcd606cea9e22":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[50,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea6493dd8835fda456f04676f1ccf7ae6464125d9462f75f47adcd606cea9e22","st":[70,360,3],"unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args/properties/tool"]},
"group#282546d0ef717ee6148f6d433290cfc30b6b76134ade12c6fba6c3c40245757f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"282546d0ef717ee6148f6d433290cfc30b6b76134ade12c6fba6c3c40245757f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:register_tool#/methods/register_tool/returns"]},
"group#919839e816e7fbf5b0be52844023130c7f7e94dbe0c2eee764959c7bd8130931":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[90,920],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"919839e816e7fbf5b0be52844023130c7f7e94dbe0c2eee764959c7bd8130931","st":[65,910,3],"unstructured":"yes","targets":["method_result:register_tool#/methods/register_tool/returns/properties/config"]},
"group#3f6b59af796c5acb33eea7b24e5df5c3e85c3e31d7cbf41f2a7d2c4d4616ac38":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f6b59af796c5acb33eea7b24e5df5c3e85c3e31d7cbf41f2a7d2c4d4616ac38","st":[30,730,3],"unstructured":"no","targets":["method_result:register_tool#/methods/register_tool/returns/properties/revision"]},
"group#b9b14e79b668be6e3773e75279b7f91fac93651755b7a811f5cd39b4bf491ef5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9b14e79b668be6e3773e75279b7f91fac93651755b7a811f5cd39b4bf491ef5","st":[65,1000,2],"unstructured":"yes","targets":["method_input:reset_config#/methods/reset_config/args"]},
"group#49f2ce5863daa1913747398750b468a8cea361fb26cf9075e8439e3973048d6e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49f2ce5863daa1913747398750b468a8cea361fb26cf9075e8439e3973048d6e","st":[57,480,3],"unstructured":"yes","targets":["method_input:reset_config#/methods/reset_config/args/properties/name"]},
"group#30cf09189af1915801d10caad6c15fa49c28e617669ca3fea2c703ea49b5694b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"30cf09189af1915801d10caad6c15fa49c28e617669ca3fea2c703ea49b5694b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reset_config#/methods/reset_config/returns"]},
"group#135d31c6632ec6bb0c7587bea9a15157e62df386bc25f236b09ab995bba8dd06":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[60,950],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"135d31c6632ec6bb0c7587bea9a15157e62df386bc25f236b09ab995bba8dd06","st":[65,880,3],"unstructured":"yes","targets":["method_result:reset_config#/methods/reset_config/returns/properties/config"]},
"group#f8b5741306af5a4aaa86cd1752082e1784e60748c5ac2ab12f72d3232fc9e5a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8b5741306af5a4aaa86cd1752082e1784e60748c5ac2ab12f72d3232fc9e5a0","st":[30,720,3],"unstructured":"no","targets":["method_result:reset_config#/methods/reset_config/returns/properties/revision"]},
"group#12b92e1fdabadd629395c18bf9619183e7af0301e1b678c51d78e198add6700c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[70,940],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12b92e1fdabadd629395c18bf9619183e7af0301e1b678c51d78e198add6700c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args"]},
"group#d55a6967fbd625a43b27c52419d5320920ac7402044c1697be0176e18ece6138":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[60,940],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d55a6967fbd625a43b27c52419d5320920ac7402044c1697be0176e18ece6138","st":[65,840,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/properties/config"]},
"group#994318b099da5764271639125b941bcc0bb102baad5f0dcb08b64f755e778009":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"994318b099da5764271639125b941bcc0bb102baad5f0dcb08b64f755e778009","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns"]},
"group#e4a5c26c3066c00b796173e36cc385649874d589936368deabafa8304df59c31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[70,940],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e4a5c26c3066c00b796173e36cc385649874d589936368deabafa8304df59c31","st":[65,840,3],"unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns/properties/config"]},
"group#2525b482bbd897921011cb50cdbb40a5ae2e5377c5f6a8ebf25bade3fa53362a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2525b482bbd897921011cb50cdbb40a5ae2e5377c5f6a8ebf25bade3fa53362a","st":[30,660,3],"unstructured":"no","targets":["method_result:update_config#/methods/update_config/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
