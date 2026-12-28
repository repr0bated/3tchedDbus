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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[30,970],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5546680ef43e4ad5b0591b31709fe162494b62b1a070f65e29a3e0533287d35","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// List of agent configurations.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[30,970],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0086accb2b2d5356f07cf71d97553f09c670bf7dc1545e42745b9c62eae80ea0","st":[57,720,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Agent name.
    #[schemars(
        description = "Agent name",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.name.render@v1")
    )]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[10,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a819427d5f01d37818269c4110c9cbc0b08e854296a2f3a73dbed4df942a52e0","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the agent is enabled.
    #[schemars(
        description = "Whether the agent is enabled",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.enabled.render@v1")
    )]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[40,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"29f5d22281a8a55bafc47598c62bbdbee1f152fd8da00704bf30bb7a1c79ac98","st":[57,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Default model override.
    #[schemars(
        description = "Default model override",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.model.render@v1")
    )]
    pub model: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3a07a928bba0b3a8a71409260f1ba16cfa5a13975a1ac73ff77143affe2a74e2","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Enabled tool names.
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
"group#c5546680ef43e4ad5b0591b31709fe162494b62b1a070f65e29a3e0533287d35":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[30,970],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5546680ef43e4ad5b0591b31709fe162494b62b1a070f65e29a3e0533287d35","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/agents"]},
"group#0086accb2b2d5356f07cf71d97553f09c670bf7dc1545e42745b9c62eae80ea0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[30,970],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0086accb2b2d5356f07cf71d97553f09c670bf7dc1545e42745b9c62eae80ea0","st":[57,720,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/name","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/name","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/name","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/name","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/name","state#/fields/agents/field_type/array/object/name"]},
"group#a819427d5f01d37818269c4110c9cbc0b08e854296a2f3a73dbed4df942a52e0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[10,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a819427d5f01d37818269c4110c9cbc0b08e854296a2f3a73dbed4df942a52e0","st":[1,1000,3],"unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/enabled","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/enabled","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/enabled","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/enabled","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/enabled","state#/fields/agents/field_type/array/object/enabled"]},
"group#29f5d22281a8a55bafc47598c62bbdbee1f152fd8da00704bf30bb7a1c79ac98":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[40,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"29f5d22281a8a55bafc47598c62bbdbee1f152fd8da00704bf30bb7a1c79ac98","st":[57,600,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/model","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/model","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/model","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/model","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/model","state#/fields/agents/field_type/array/object/model"]},
"group#3a07a928bba0b3a8a71409260f1ba16cfa5a13975a1ac73ff77143affe2a74e2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3a07a928bba0b3a8a71409260f1ba16cfa5a13975a1ac73ff77143affe2a74e2","st":[3,960,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/tools","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/tools","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/tools","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/tools","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/tools","state#/fields/agents/field_type/array/object/tools"]},
"group#48ee9d381b0430a4cbd62eb8d3bd98a54e9590001b9940fd78cdb42c990ce119":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"48ee9d381b0430a4cbd62eb8d3bd98a54e9590001b9940fd78cdb42c990ce119","st":[3,760,3],"unstructured":"yes","targets":["state#/fields/agents/field_type/array"]},
"group#a888ce7bc26b0914e745073ffc313068846c41c10cf416894324a6070eac2c54":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a888ce7bc26b0914e745073ffc313068846c41c10cf416894324a6070eac2c54","st":[57,460,3],"unstructured":"yes","targets":["state#/fields/agents/field_type/array/object/tools/field_type/array"]},
"group#f996d3e8835b791b3d30978f36bcde143f4dad4fa02587018cebf31966c8b892":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f996d3e8835b791b3d30978f36bcde143f4dad4fa02587018cebf31966c8b892","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args"]},
"group#16144263ca37ea6c5a7bee3f191f8672092347cf2508247e90d1dfd7c8aca6c8":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[20,980],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16144263ca37ea6c5a7bee3f191f8672092347cf2508247e90d1dfd7c8aca6c8","st":[57,500,3],"unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args/properties/name"]},
"group#342f2415ee65ee937010b5bed65d7d4e4735510353642042425769b857a48ce7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[30,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"342f2415ee65ee937010b5bed65d7d4e4735510353642042425769b857a48ce7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#82422f7f8435c339991737792caef5f947a98eec5caf670c4f3ce8cb124d8fe9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"82422f7f8435c339991737792caef5f947a98eec5caf670c4f3ce8cb124d8fe9","st":[65,990,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig"]},
"group#e6372db6f1d1a237aebf961e6ae3c48d9e97416d2e8d63f542c73bed427744bc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6372db6f1d1a237aebf961e6ae3c48d9e97416d2e8d63f542c73bed427744bc","st":[57,430,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/tools/items","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/tools/items","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/tools/items","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/tools/items","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/tools/items"]},
"group#358bc15ea96f17d6db77830f84f97f42ed024dee9b4746350d9c77e3372570fe":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[70,940],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"358bc15ea96f17d6db77830f84f97f42ed024dee9b4746350d9c77e3372570fe","st":[65,860,3],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#64a09fc21bb473c0c0fea7b1e837b484bcd1a13c3b3e9f36e6c5b8274bffb87d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[50,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"64a09fc21bb473c0c0fea7b1e837b484bcd1a13c3b3e9f36e6c5b8274bffb87d","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/0"]},
"group#a31b67ed210627bc2dff0648401f709bf8e56ef3741ea77e0ace6d10226a5ecf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a31b67ed210627bc2dff0648401f709bf8e56ef3741ea77e0ace6d10226a5ecf","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/1"]},
"group#dbc8744ee671be2e64f311d88aad6a7bd869c8d163712437f58a8709b7a1ce39":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dbc8744ee671be2e64f311d88aad6a7bd869c8d163712437f58a8709b7a1ce39","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_tools#/methods/list_tools/args"]},
"group#c22c5086d18525213722a71f2cd7d502b5f1e19ece5fc7ffac59f985fd2a3c67":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[30,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c22c5086d18525213722a71f2cd7d502b5f1e19ece5fc7ffac59f985fd2a3c67","st":[57,490,3],"unstructured":"yes","targets":["method_input:list_tools#/methods/list_tools/args/properties/name"]},
"group#6f6a0d6a5157e8a821dceee462e77dae797cf291deb6bca1d414fec16ff929e1":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6f6a0d6a5157e8a821dceee462e77dae797cf291deb6bca1d414fec16ff929e1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns"]},
"group#5ab82c171023a11fbf7662b036eae3ef374c71ab0e35eb62aa1f6844433e3b6f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[40,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5ab82c171023a11fbf7662b036eae3ef374c71ab0e35eb62aa1f6844433e3b6f","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools"]},
"group#73f153d0a4c76a5b2fb7462490d7611e5c8af1704c231aa0486473a9ca37178f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73f153d0a4c76a5b2fb7462490d7611e5c8af1704c231aa0486473a9ca37178f","st":[66,400,3],"unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools/items"]},
"group#662727924936d95404c45eb5975f33ad98ff0faf52aff15eb9dc0775e34adfe6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"662727924936d95404c45eb5975f33ad98ff0faf52aff15eb9dc0775e34adfe6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args"]},
"group#b5f5b873770139f1d37dd51258d26a24ede7dd9e6f4854e665c4e129feec15ae":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[40,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b5f5b873770139f1d37dd51258d26a24ede7dd9e6f4854e665c4e129feec15ae","st":[57,620,3],"unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args/properties/name"]},
"group#974bef716ac31902efbd6f3162cd34d19c5ea43c1af9e1ce743e5e0aa3380d42":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[50,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"974bef716ac31902efbd6f3162cd34d19c5ea43c1af9e1ce743e5e0aa3380d42","st":[70,360,3],"unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args/properties/tool"]},
"group#8e954ebec33f2b2243d936aac4bec2379d2073427a17cdae6e46aa53ad39efad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8e954ebec33f2b2243d936aac4bec2379d2073427a17cdae6e46aa53ad39efad","st":[65,1000,2],"unstructured":"yes","targets":["method_result:register_tool#/methods/register_tool/returns"]},
"group#3eda1cd7c6d9a0098b02af926c9a0c9bf02cc20337db2eb1c4d81c176ecf8fd9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[90,920],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3eda1cd7c6d9a0098b02af926c9a0c9bf02cc20337db2eb1c4d81c176ecf8fd9","st":[65,910,3],"unstructured":"yes","targets":["method_result:register_tool#/methods/register_tool/returns/properties/config"]},
"group#340678fcec1921d3afe9fee769acec0edbede27abdb89bcad3879522dfe5bf85":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"340678fcec1921d3afe9fee769acec0edbede27abdb89bcad3879522dfe5bf85","st":[30,730,3],"unstructured":"no","targets":["method_result:register_tool#/methods/register_tool/returns/properties/revision"]},
"group#a39d88c77620e6ff6d1c7d46ee1e0580ae7170bebe57010f4e84af265275ec74":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a39d88c77620e6ff6d1c7d46ee1e0580ae7170bebe57010f4e84af265275ec74","st":[65,1000,2],"unstructured":"yes","targets":["method_input:reset_config#/methods/reset_config/args"]},
"group#45b291b2485db45e74d374af310d648221679a209afa6c1c73e6b832456dfeb6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45b291b2485db45e74d374af310d648221679a209afa6c1c73e6b832456dfeb6","st":[57,480,3],"unstructured":"yes","targets":["method_input:reset_config#/methods/reset_config/args/properties/name"]},
"group#f32502faf88e8c9b89f9940540e4ea37f2de5c8c0b92703e4b25e7cdf0cfc63f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f32502faf88e8c9b89f9940540e4ea37f2de5c8c0b92703e4b25e7cdf0cfc63f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reset_config#/methods/reset_config/returns"]},
"group#bfb1af8d7c585542346eaf93857c0969764124e5e856e912c9931fadf14c43b9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[60,950],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bfb1af8d7c585542346eaf93857c0969764124e5e856e912c9931fadf14c43b9","st":[65,880,3],"unstructured":"yes","targets":["method_result:reset_config#/methods/reset_config/returns/properties/config"]},
"group#f4d1733165c0304df6f9cbbb6f95ac9bc3ad86666733d8871d5e35f571343da7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4d1733165c0304df6f9cbbb6f95ac9bc3ad86666733d8871d5e35f571343da7","st":[30,720,3],"unstructured":"no","targets":["method_result:reset_config#/methods/reset_config/returns/properties/revision"]},
"group#484f49222483965efc66b66ac824f3471eb7187ab65ed8412f0f34da8d59928a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[70,940],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"484f49222483965efc66b66ac824f3471eb7187ab65ed8412f0f34da8d59928a","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args"]},
"group#9f60b49b202589021427ff3fbe86a0ea52ed1ffa16f402068673a037191bf6b5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[60,940],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9f60b49b202589021427ff3fbe86a0ea52ed1ffa16f402068673a037191bf6b5","st":[65,840,3],"unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/properties/config"]},
"group#1d1aab37f159d4b9c1e95130121b5218b56e29ca34d933d9456c68d58341b8bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d1aab37f159d4b9c1e95130121b5218b56e29ca34d933d9456c68d58341b8bd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns"]},
"group#e449dccf2ad684f3457d32410a76c72cb98c98d2a616656ae5d6f9ca2ef6f2d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[70,940],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e449dccf2ad684f3457d32410a76c72cb98c98d2a616656ae5d6f9ca2ef6f2d3","st":[65,840,3],"unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns/properties/config"]},
"group#9f1b1c1200933a5a36ddb68c6efdb8b4dfbbb8a44a13761f1c26e29e8e6d0824":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f1b1c1200933a5a36ddb68c6efdb8b4dfbbb8a44a13761f1c26e29e8e6d0824","st":[30,660,3],"unstructured":"no","targets":["method_result:update_config#/methods/update_config/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
