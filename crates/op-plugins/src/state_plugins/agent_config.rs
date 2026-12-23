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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[30,970],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd33d90b333178a402e8545b7d88dbe81f76eac81a8639d2379f4e1943a3278b","unstructured":"yes"} */ /// List of agent configurations.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[30,970],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f07dedff54bd6487188f74c0f059e2fa64c63518e05d3ae07f43ceb7cbcd3b43","unstructured":"yes"} */ /// Agent name.
    #[schemars(
        description = "Agent name",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.name.render@v1")
    )]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[10,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fb907c3ee36a9d48bd222476b698d6f7d1247133c5e921fb23985a21af227c9b","unstructured":"no"} */ /// Whether the agent is enabled.
    #[schemars(
        description = "Whether the agent is enabled",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.enabled.render@v1")
    )]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[40,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0f7ee277ef52599b1d240e2b8b32b22ef923ed7a391a5b4edad8ec1596635488","unstructured":"yes"} */ /// Default model override.
    #[schemars(
        description = "Default model override",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.model.render@v1")
    )]
    pub model: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a6bb3f626818d188709c950ee95e984ba05266873e78449e9359990b73e8dd06","unstructured":"yes"} */ /// Enabled tool names.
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
"group#cd33d90b333178a402e8545b7d88dbe81f76eac81a8639d2379f4e1943a3278b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[30,970],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd33d90b333178a402e8545b7d88dbe81f76eac81a8639d2379f4e1943a3278b","unstructured":"yes","targets":["state#/fields/agents"]},
"group#f07dedff54bd6487188f74c0f059e2fa64c63518e05d3ae07f43ceb7cbcd3b43":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[30,970],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f07dedff54bd6487188f74c0f059e2fa64c63518e05d3ae07f43ceb7cbcd3b43","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/name","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/name","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/name","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/name","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/name","state#/fields/agents/field_type/array/object/name"]},
"group#fb907c3ee36a9d48bd222476b698d6f7d1247133c5e921fb23985a21af227c9b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"application_component","ip":[10,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fb907c3ee36a9d48bd222476b698d6f7d1247133c5e921fb23985a21af227c9b","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/enabled","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/enabled","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/enabled","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/enabled","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/enabled","state#/fields/agents/field_type/array/object/enabled"]},
"group#0f7ee277ef52599b1d240e2b8b32b22ef923ed7a391a5b4edad8ec1596635488":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[40,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0f7ee277ef52599b1d240e2b8b32b22ef923ed7a391a5b4edad8ec1596635488","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/model","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/model","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/model","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/model","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/model","state#/fields/agents/field_type/array/object/model"]},
"group#a6bb3f626818d188709c950ee95e984ba05266873e78449e9359990b73e8dd06":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a6bb3f626818d188709c950ee95e984ba05266873e78449e9359990b73e8dd06","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/tools","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/tools","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/tools","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/tools","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/tools","state#/fields/agents/field_type/array/object/tools"]},
"group#26e7450a17cff5a3f82604af253c3fc3082c250237d3c37d64ec6e4de200574f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"26e7450a17cff5a3f82604af253c3fc3082c250237d3c37d64ec6e4de200574f","unstructured":"yes","targets":["state#/fields/agents/field_type/array"]},
"group#2d95ad5dad63e5095bdd6e1ee605c60fc86648912fff2c2b8501273c377b3cc0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d95ad5dad63e5095bdd6e1ee605c60fc86648912fff2c2b8501273c377b3cc0","unstructured":"yes","targets":["state#/fields/agents/field_type/array/object/tools/field_type/array"]},
"group#8746bc8f3bc305006f23a549a6260093e4624b677b816f0272bd4defe0bcd670":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8746bc8f3bc305006f23a549a6260093e4624b677b816f0272bd4defe0bcd670","unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args"]},
"group#b3450d95cce4e2c8eeff0dd193f60c4def801ca67982a122665ba10c35ed26d0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[20,980],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3450d95cce4e2c8eeff0dd193f60c4def801ca67982a122665ba10c35ed26d0","unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args/properties/name"]},
"group#5695500ea9f586efa50ce378e71911b83222a6e482c6fdd3e16675659c264ba3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[30,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5695500ea9f586efa50ce378e71911b83222a6e482c6fdd3e16675659c264ba3","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#194895858ed8c7c9dc90064fd9c69166d5167faf51fe4e5cf626150c01dd16eb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"194895858ed8c7c9dc90064fd9c69166d5167faf51fe4e5cf626150c01dd16eb","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig"]},
"group#ba912a8df996f304618670f823d9b2f629dc7d19494c31b079df9cee166621f2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba912a8df996f304618670f823d9b2f629dc7d19494c31b079df9cee166621f2","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/tools/items","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/tools/items","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/tools/items","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/tools/items","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/tools/items"]},
"group#f4222b33981d3071d1db2fa5f21df36de333625154595240d6e7e0e7d44b7623":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[70,940],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f4222b33981d3071d1db2fa5f21df36de333625154595240d6e7e0e7d44b7623","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#8c88136c6601bb2bdfb8fa8787f2ef583c2c2cad6e45c092abdfb18ffc8e281e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[50,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8c88136c6601bb2bdfb8fa8787f2ef583c2c2cad6e45c092abdfb18ffc8e281e","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/0"]},
"group#0f5fc499ea848aeeeb74f101c5ed0b2f77fc25ed321065499a0147f145a5759a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f5fc499ea848aeeeb74f101c5ed0b2f77fc25ed321065499a0147f145a5759a","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/1"]},
"group#f11e268bb6229cb3ce42c35da9d3bf2da9226a14859a8bbce303714201bc96e4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f11e268bb6229cb3ce42c35da9d3bf2da9226a14859a8bbce303714201bc96e4","unstructured":"yes","targets":["method_input:list_tools#/methods/list_tools/args"]},
"group#18bccd7c61570ae9b56b0d3f08e609d74822e74febbfe4ebc1d7bece2bdd1395":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[30,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18bccd7c61570ae9b56b0d3f08e609d74822e74febbfe4ebc1d7bece2bdd1395","unstructured":"yes","targets":["method_input:list_tools#/methods/list_tools/args/properties/name"]},
"group#90b771fbf0dcc3a1668ea8c342ced34b91fa752eacff8a21f5c5ff76a7a93b55":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"90b771fbf0dcc3a1668ea8c342ced34b91fa752eacff8a21f5c5ff76a7a93b55","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns"]},
"group#bc694a01e78861ebac6d2fd990b2a2c79a4c6c84de45f84caad54af93745206f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[40,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc694a01e78861ebac6d2fd990b2a2c79a4c6c84de45f84caad54af93745206f","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools"]},
"group#d835b8e335f63fc356f031ee7bed5523f24f1fbb53e532ea20dbf9e2ebc8d00d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d835b8e335f63fc356f031ee7bed5523f24f1fbb53e532ea20dbf9e2ebc8d00d","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools/items"]},
"group#88c0600b39e6101841a8216ebc51de1a505502425ff14ddbb34c17aa777c1e18":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"88c0600b39e6101841a8216ebc51de1a505502425ff14ddbb34c17aa777c1e18","unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args"]},
"group#964300f6914c592856637910d13919e8237352e1bf3be1944cfb5b358946d4cd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[40,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"964300f6914c592856637910d13919e8237352e1bf3be1944cfb5b358946d4cd","unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args/properties/name"]},
"group#f33ab52c14b4371738669b6f3682bebaf915582c15b32e5498b6a5004cf2d9cc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[50,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f33ab52c14b4371738669b6f3682bebaf915582c15b32e5498b6a5004cf2d9cc","unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args/properties/tool"]},
"group#1ba829b32f03c97e033104e26efbe4caa6e968f3d1f63c52d45ae3f1bb1cc3af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ba829b32f03c97e033104e26efbe4caa6e968f3d1f63c52d45ae3f1bb1cc3af","unstructured":"yes","targets":["method_result:register_tool#/methods/register_tool/returns"]},
"group#83530fd89fdd2c38949a0cc732fa5ba6441e2c1d9430844cb3132fa257c61bf7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[90,920],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"83530fd89fdd2c38949a0cc732fa5ba6441e2c1d9430844cb3132fa257c61bf7","unstructured":"yes","targets":["method_result:register_tool#/methods/register_tool/returns/properties/config"]},
"group#3f9f1a101bbee70e653fd8248ed5db006e7d8c73926257897a5606836850c4c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f9f1a101bbee70e653fd8248ed5db006e7d8c73926257897a5606836850c4c6","unstructured":"no","targets":["method_result:register_tool#/methods/register_tool/returns/properties/revision"]},
"group#f6e2e62c20cca20dfa6dea28c9ed29a2c67413e07e76186f684429a4c0723fbd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6e2e62c20cca20dfa6dea28c9ed29a2c67413e07e76186f684429a4c0723fbd","unstructured":"yes","targets":["method_input:reset_config#/methods/reset_config/args"]},
"group#10e4249509537aa41f2bf4e6c94452a138e93ebae99e9f82cd4cd2b6ea5f7c38":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10e4249509537aa41f2bf4e6c94452a138e93ebae99e9f82cd4cd2b6ea5f7c38","unstructured":"yes","targets":["method_input:reset_config#/methods/reset_config/args/properties/name"]},
"group#c1ceaa8d05901bf676e0391808039eb5c3f8c501b185538054879d639156a600":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1ceaa8d05901bf676e0391808039eb5c3f8c501b185538054879d639156a600","unstructured":"yes","targets":["method_result:reset_config#/methods/reset_config/returns"]},
"group#45f61096146a085881fddae2e1dc9c4627ebc443a989751e7df1735f8386469c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[60,950],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"45f61096146a085881fddae2e1dc9c4627ebc443a989751e7df1735f8386469c","unstructured":"yes","targets":["method_result:reset_config#/methods/reset_config/returns/properties/config"]},
"group#56f2b48c934368383fe619372833eb06fcc7a6d542e6174394cc6c3b736d8937":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56f2b48c934368383fe619372833eb06fcc7a6d542e6174394cc6c3b736d8937","unstructured":"no","targets":["method_result:reset_config#/methods/reset_config/returns/properties/revision"]},
"group#5b3196217300646f68839f7a3e90772ae43713f49c34d3f1c4984af3a7844bef":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[70,940],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b3196217300646f68839f7a3e90772ae43713f49c34d3f1c4984af3a7844bef","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args"]},
"group#3cbcaa6dc886ccf8b16542b6a847a8af90b78eb92e51be29ce8ff2cf67a0945c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[60,940],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3cbcaa6dc886ccf8b16542b6a847a8af90b78eb92e51be29ce8ff2cf67a0945c","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/properties/config"]},
"group#b10370ec8f690b45266c5d826e54e096c7fe45216353cffb45b14556bc1ea1fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b10370ec8f690b45266c5d826e54e096c7fe45216353cffb45b14556bc1ea1fa","unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns"]},
"group#26cdc61f48d92bfc6f89ba222bce5e5a6dda077df10dd425cc39c63907a65093":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[70,940],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"26cdc61f48d92bfc6f89ba222bce5e5a6dda077df10dd425cc39c63907a65093","unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns/properties/config"]},
"group#2ffa83ca29e44f181aac04316b5d04e88ebd8944584d72117b7b3568a1b79d26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ffa83ca29e44f181aac04316b5d04e88ebd8944584d72117b7b3568a1b79d26","unstructured":"no","targets":["method_result:update_config#/methods/update_config/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
