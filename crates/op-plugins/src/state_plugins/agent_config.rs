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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e335b9052c1e65bb87d0d84dd8a9cbf472818087e3f2fbf5ce76b6afc45c61b","unstructured":"yes"} */ /// List of agent configurations.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68836f6b8408a4f10f0123d38c54e3a2214bcc748d5a8c3fa87c66afbec2c0ef","unstructured":"yes"} */ /// Agent name.
    #[schemars(
        description = "Agent name",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.name.render@v1")
    )]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e7bdd3ace38d29fcb3dc00c9920a19dbea7c265033bef172eda40d6ea6714786","unstructured":"no"} */ /// Whether the agent is enabled.
    #[schemars(
        description = "Whether the agent is enabled",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.enabled.render@v1")
    )]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6173c133f4c8e6abe2d485daa9401169af325cb0ccf08ceeb09996bd8090b837","unstructured":"yes"} */ /// Default model override.
    #[schemars(
        description = "Default model override",
        extend("x-oscal-subid" = "exp.software.agent-config.agent.model.render@v1")
    )]
    pub model: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"03d262a34276b8cb4337fdf28483e34ef7d4e61d314c065363f9367026fbb423","unstructured":"yes"} */ /// Enabled tool names.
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
"group#4e335b9052c1e65bb87d0d84dd8a9cbf472818087e3f2fbf5ce76b6afc45c61b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e335b9052c1e65bb87d0d84dd8a9cbf472818087e3f2fbf5ce76b6afc45c61b","unstructured":"yes","targets":["state#/fields/agents"]},
"group#68836f6b8408a4f10f0123d38c54e3a2214bcc748d5a8c3fa87c66afbec2c0ef":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68836f6b8408a4f10f0123d38c54e3a2214bcc748d5a8c3fa87c66afbec2c0ef","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/name","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/name","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/name","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/name","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/name","state#/fields/agents/field_type/array/object/name"]},
"group#e7bdd3ace38d29fcb3dc00c9920a19dbea7c265033bef172eda40d6ea6714786":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e7bdd3ace38d29fcb3dc00c9920a19dbea7c265033bef172eda40d6ea6714786","unstructured":"no","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/enabled","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/enabled","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/enabled","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/enabled","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/enabled","state#/fields/agents/field_type/array/object/enabled"]},
"group#6173c133f4c8e6abe2d485daa9401169af325cb0ccf08ceeb09996bd8090b837":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6173c133f4c8e6abe2d485daa9401169af325cb0ccf08ceeb09996bd8090b837","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/model","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/model","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/model","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/model","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/model","state#/fields/agents/field_type/array/object/model"]},
"group#03d262a34276b8cb4337fdf28483e34ef7d4e61d314c065363f9367026fbb423":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"03d262a34276b8cb4337fdf28483e34ef7d4e61d314c065363f9367026fbb423","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/tools","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/tools","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/tools","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/tools","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/tools","state#/fields/agents/field_type/array/object/tools"]},
"group#4d1a3dc5ab07826a55dfd901757dcef8996f32ae74b6012ea2706b623617bbca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4d1a3dc5ab07826a55dfd901757dcef8996f32ae74b6012ea2706b623617bbca","unstructured":"yes","targets":["state#/fields/agents/field_type/array"]},
"group#1dd2cbf7d88ad1f0984ba298e4f5d4da113feaef7b7c0b86585880ef43192778":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1dd2cbf7d88ad1f0984ba298e4f5d4da113feaef7b7c0b86585880ef43192778","unstructured":"yes","targets":["state#/fields/agents/field_type/array/object/tools/field_type/array"]},
"group#7096e79147fa66848e9547ad8f3589381e7ee2dde392b122321ac83183ca2799":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7096e79147fa66848e9547ad8f3589381e7ee2dde392b122321ac83183ca2799","unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args"]},
"group#244507abad9d382ae4ec0a92168ca28353d14eeda3f0a655b43ebc1221707fde":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"244507abad9d382ae4ec0a92168ca28353d14eeda3f0a655b43ebc1221707fde","unstructured":"yes","targets":["method_input:get_config#/methods/get_config/args/properties/name"]},
"group#5542edb837d3c3066179b119fde301f57095dc178c549362d9c96a707f30b83c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5542edb837d3c3066179b119fde301f57095dc178c549362d9c96a707f30b83c","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#3b19312527c5f1efda1d73618f9b93beaeaa6c8724edad4989c4ffdd96e90191":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3b19312527c5f1efda1d73618f9b93beaeaa6c8724edad4989c4ffdd96e90191","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig"]},
"group#1669e59a68387a8bc2a17b1288c767d21c2b3b3db9bcd2533dddb44a48329e99":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1669e59a68387a8bc2a17b1288c767d21c2b3b3db9bcd2533dddb44a48329e99","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/$defs/AgentConfig/properties/tools/items","method_result:get_config#/methods/get_config/returns/$defs/AgentConfig/properties/tools/items","method_result:register_tool#/methods/register_tool/returns/$defs/AgentConfig/properties/tools/items","method_result:reset_config#/methods/reset_config/returns/$defs/AgentConfig/properties/tools/items","method_result:update_config#/methods/update_config/returns/$defs/AgentConfig/properties/tools/items"]},
"group#5eab97412027d278aceded55a2e77830e2983e3726a137e115916a3a87c34806":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5eab97412027d278aceded55a2e77830e2983e3726a137e115916a3a87c34806","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#72a2626996ce99ac12465f19cff6e4b1c4d08a1c029a50073177f4d337c1767e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"72a2626996ce99ac12465f19cff6e4b1c4d08a1c029a50073177f4d337c1767e","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/0"]},
"group#3cab19847dd7f4ddbe1a893c734db103ff9555c251ef93139b8a8216b231762b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cab19847dd7f4ddbe1a893c734db103ff9555c251ef93139b8a8216b231762b","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/properties/config/anyOf/1"]},
"group#623e4b564b5198b644c7e464e64ccd2e9dceba71c22ac4e0d38648ec89908194":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"623e4b564b5198b644c7e464e64ccd2e9dceba71c22ac4e0d38648ec89908194","unstructured":"yes","targets":["method_input:list_tools#/methods/list_tools/args"]},
"group#a80264c74b985f1f4728a12b2f7594268834602649e970ee1618efa547609ca1":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a80264c74b985f1f4728a12b2f7594268834602649e970ee1618efa547609ca1","unstructured":"yes","targets":["method_input:list_tools#/methods/list_tools/args/properties/name"]},
"group#c5e1091a02c74c444d53d8922e6548de0fdf5546136fb5798f6d62e111169b74":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5e1091a02c74c444d53d8922e6548de0fdf5546136fb5798f6d62e111169b74","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns"]},
"group#8197bd77a4ec5156c07c1772fb8cf3048bb0b771f9dadf24fe1d5ebd34641fb2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8197bd77a4ec5156c07c1772fb8cf3048bb0b771f9dadf24fe1d5ebd34641fb2","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools"]},
"group#5d51f08576016de6984e157768fd1506286b354039b177b75775587875e5f0f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d51f08576016de6984e157768fd1506286b354039b177b75775587875e5f0f1","unstructured":"yes","targets":["method_result:list_tools#/methods/list_tools/returns/properties/tools/items"]},
"group#8b9fa490facb43a3aac5978c16262731698a66008f8ce900f463c1e71ef8a32f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b9fa490facb43a3aac5978c16262731698a66008f8ce900f463c1e71ef8a32f","unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args"]},
"group#d922e9548841bd601f8c66e6335d41529c6e3d2172aeee37793164b7c2bf013e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d922e9548841bd601f8c66e6335d41529c6e3d2172aeee37793164b7c2bf013e","unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args/properties/name"]},
"group#9ff93d3541b40055e878bcf1a0d817545fdf0f52e66af91a4c5b8a1b8bc4e86e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ff93d3541b40055e878bcf1a0d817545fdf0f52e66af91a4c5b8a1b8bc4e86e","unstructured":"yes","targets":["method_input:register_tool#/methods/register_tool/args/properties/tool"]},
"group#1d5e34925b85e73521aded532bca7032ce343074d805eda28f05c74b69793e31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d5e34925b85e73521aded532bca7032ce343074d805eda28f05c74b69793e31","unstructured":"yes","targets":["method_result:register_tool#/methods/register_tool/returns"]},
"group#a49c6d0b79cfa8589fe828bf6aa44d19653fb67c1999fe04ebbabdd5f9fb6783":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a49c6d0b79cfa8589fe828bf6aa44d19653fb67c1999fe04ebbabdd5f9fb6783","unstructured":"yes","targets":["method_result:register_tool#/methods/register_tool/returns/properties/config"]},
"group#eb365af014304343a0eadbd30213b8c7253f418b72cb55a56828facb082f6520":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb365af014304343a0eadbd30213b8c7253f418b72cb55a56828facb082f6520","unstructured":"no","targets":["method_result:register_tool#/methods/register_tool/returns/properties/revision"]},
"group#58b0902a26e78c55bcd633233b8184eb8e73ce626a2c0810b6e39cb12190542d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58b0902a26e78c55bcd633233b8184eb8e73ce626a2c0810b6e39cb12190542d","unstructured":"yes","targets":["method_input:reset_config#/methods/reset_config/args"]},
"group#f16eff7a0734926f4f1b6266a468d71f6e6781957d57ac1e01de7b7137b8530b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f16eff7a0734926f4f1b6266a468d71f6e6781957d57ac1e01de7b7137b8530b","unstructured":"yes","targets":["method_input:reset_config#/methods/reset_config/args/properties/name"]},
"group#f44e02c3eeaa0f91ae3d86e021da4170aa4e7ee05b3f3cfbe27887642feb7275":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f44e02c3eeaa0f91ae3d86e021da4170aa4e7ee05b3f3cfbe27887642feb7275","unstructured":"yes","targets":["method_result:reset_config#/methods/reset_config/returns"]},
"group#61963fc89be729d339facccb08c4fb537b479ed6ecced6cdcedb9219c4a971bf":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"61963fc89be729d339facccb08c4fb537b479ed6ecced6cdcedb9219c4a971bf","unstructured":"yes","targets":["method_result:reset_config#/methods/reset_config/returns/properties/config"]},
"group#01aa55fd269e4f6e2c3c9c5d87405017507269f02cc0e57923a0858dae00d4a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01aa55fd269e4f6e2c3c9c5d87405017507269f02cc0e57923a0858dae00d4a9","unstructured":"no","targets":["method_result:reset_config#/methods/reset_config/returns/properties/revision"]},
"group#eeb820217245d9a4e8b7b5094cfed3166e32c8271580a4e8c1d68582b7b31698":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eeb820217245d9a4e8b7b5094cfed3166e32c8271580a4e8c1d68582b7b31698","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args"]},
"group#0e8621aabda18ab6276e979bc489e5db7b4e3a26612528dc65acbad18cf42886":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0e8621aabda18ab6276e979bc489e5db7b4e3a26612528dc65acbad18cf42886","unstructured":"yes","targets":["method_input:update_config#/methods/update_config/args/properties/config"]},
"group#6f530abe095e6e4376c4c38e6d167885bad5ea0dd31ca8a829996d95ca76838c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f530abe095e6e4376c4c38e6d167885bad5ea0dd31ca8a829996d95ca76838c","unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns"]},
"group#64d66ed90b55e2e8e649aba923d452d0aa83fdad403f243395e99712e14d4343":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"64d66ed90b55e2e8e649aba923d452d0aa83fdad403f243395e99712e14d4343","unstructured":"yes","targets":["method_result:update_config#/methods/update_config/returns/properties/config"]},
"group#fbc67f8863bbe486076c4b6db76b3b7dc197c24d6d348858c1d1932923c29202":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbc67f8863bbe486076c4b6db76b3b7dc197c24d6d348858c1d1932923c29202","unstructured":"no","targets":["method_result:update_config#/methods/update_config/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
