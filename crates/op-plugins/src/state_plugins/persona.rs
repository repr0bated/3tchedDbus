//! GB.Persona plugin — schemars-seeded, D-Bus-backed agent persona catalog.
//!
//! Projects the live agent-persona catalog from `op-agents` through the
//! `org.opdbus.v1.plugins` surface. The catalog is live, not mocked.

use super::plugin_scaffold_helpers::{AckOutput, method_decl_from_schemars_with_output};
use anyhow::Result;
use async_trait::async_trait;
use op_agents::builtin_agent_descriptors;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

// =============================================================================
// PLUGIN ENTRY: identity and typed schema seed
// =============================================================================

const PLUGIN_NAME: &str = "persona";
const PLUGIN_VERSION: &str = "1.1.0";
const PLUGIN_CATEGORY: &str = "agents";
const PLUGIN_DESCRIPTION: &str =
    "Agent persona catalog — built-in agent types, names, descriptions, operations";
const PLUGIN_DISPLAY_NAME: &str = "GB.Persona";

/// A single agent persona.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.agent.persona.persona.render@v1"))]
pub struct Persona {
    /// Agent type identifier.
    #[schemars(
        description = "Agent type identifier",
        extend("x-oscal-subid" = "exp.agent.persona.agent-type.render@v1")
    )]
    pub agent_type: String,

    /// Display name.
    #[schemars(
        description = "Display name",
        extend("x-oscal-subid" = "exp.agent.persona.name.render@v1")
    )]
    pub name: String,

    /// Description of the persona.
    #[schemars(
        description = "Description of the persona",
        extend("x-oscal-subid" = "exp.agent.persona.description.render@v1")
    )]
    pub description: String,

    /// Agent category: execution | persona | orchestration.
    #[schemars(
        description = "Agent category (execution, persona, orchestration)",
        extend("x-oscal-subid" = "exp.agent.persona.category.render@v1")
    )]
    pub category: String,

    /// Supported operations.
    #[serde(default)]
    #[schemars(
        description = "Supported operations",
        extend("x-oscal-subid" = "exp.agent.persona.operations.render@v1")
    )]
    pub operations: Vec<String>,

    /// Per-operation JSON Schemas (input + output).
    #[serde(default)]
    #[schemars(
        description = "Per-operation JSON Schemas",
        extend("x-oscal-subid" = "sch.agent.persona.operation-schemas.render@v1")
    )]
    pub operation_schemas: Vec<PersonaOperationSchema>,
}

/// JSON Schema contract for one agent operation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.agent.persona.operation.schema@v1"))]
pub struct PersonaOperationSchema {
    pub name: String,
    pub description: String,
    /// JSON Schema for operation arguments.
    #[schemars(with = "serde_json::Value")]
    pub input_schema: serde_json::Value,
    /// JSON Schema for operation results.
    #[schemars(with = "serde_json::Value")]
    pub output_schema: serde_json::Value,
}

/// Persona catalog live state.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.agent.plugin.persona.schema@v2"))]
#[schemars(extend("x-oscal-category" = "agents"))]
pub struct PersonaState {
    /// Current status.
    #[schemars(
        description = "Current status",
        extend("x-oscal-subid" = "obs.agent.persona.status.observe@v1")
    )]
    pub status: String,

    /// Number of personas in the catalog.
    #[schemars(
        description = "Number of personas in the catalog",
        extend("x-oscal-subid" = "obs.agent.persona.count.observe@v1")
    )]
    pub persona_count: usize,

    /// Available personas.
    #[serde(default)]
    #[schemars(
        description = "Available personas",
        extend("x-oscal-subid" = "exp.agent.persona.catalog.render@v1")
    )]
    pub personas: Vec<Persona>,
}

// =============================================================================
// METHOD INPUT/OUTPUT TYPES
// =============================================================================

/// Input for GetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.identity.get.input@v1"))]
pub struct GetIdentityInput {
    /// Agent type to get identity for.
    pub agent_type: String,
}

/// Output for GetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.identity.get.output@v1"))]
pub struct GetIdentityOutput {
    /// The persona identity, if found.
    pub persona: Option<Persona>,
}

/// Input for SetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.identity.set.input@v1"))]
pub struct SetIdentityInput {
    /// Agent type to set identity for.
    pub agent_type: String,
    /// New name.
    pub name: String,
    /// New description (optional).
    #[serde(default)]
    pub description: Option<String>,
}

/// Input for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.authenticate.input@v1"))]
pub struct AuthenticateInput {
    /// Agent type to authenticate.
    pub agent_type: String,
    /// Credentials map.
    pub credentials: std::collections::HashMap<String, String>,
}

/// Output for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.authenticate.output@v1"))]
pub struct AuthenticateOutput {
    /// Whether authentication succeeded.
    pub authenticated: bool,
    /// Auth token, if successful.
    #[serde(default)]
    pub token: Option<String>,
}

/// Input for Execute — run a catalog agent operation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.execute.input@v1"))]
pub struct ExecuteInput {
    /// Agent type from the catalog (e.g. rust-pro, memory).
    pub agent_type: String,
    /// Operation name advertised by that agent.
    pub operation: String,
    /// Optional working path.
    #[serde(default)]
    pub path: Option<String>,
    /// Free-form query (persona agents).
    #[serde(default)]
    pub query: Option<String>,
    /// Operation arguments object.
    #[serde(default)]
    #[schemars(with = "serde_json::Value")]
    pub args: Option<serde_json::Value>,
}

/// Output for Execute.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.execute.output@v1"))]
pub struct ExecuteOutput {
    pub success: bool,
    pub agent_type: String,
    pub operation: String,
    #[schemars(with = "serde_json::Value")]
    pub data: serde_json::Value,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    #[schemars(with = "serde_json::Value")]
    pub metadata: Option<serde_json::Value>,
}

// =============================================================================
// PLUGIN BODY: D-Bus-backed behavior only
// =============================================================================

pub struct PersonaPlugin;

impl Default for PersonaPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl PersonaPlugin {
    pub fn new() -> Self {
        Self
    }

    /// Enumerate the live persona catalog from the real agent implementations.
    fn live() -> PersonaState {
        let personas: Vec<Persona> = builtin_agent_descriptors()
            .into_iter()
            .map(|d| {
                let category = format!("{:?}", d.category).to_lowercase();
                let operation_schemas = d
                    .operations
                    .iter()
                    .map(|op| PersonaOperationSchema {
                        name: op.clone(),
                        description: format!("{}: {}", d.description, op),
                        input_schema: serde_json::to_value(
                            &super::cognitive_agents::catalog_agent_method(&d.agent_type, op)
                                .expect("agent has a cognitive method contract")
                                .declaration
                                .args,
                        )
                        .expect("input schema serializes"),
                        output_schema: serde_json::to_value(
                            &super::cognitive_agents::catalog_agent_method(&d.agent_type, op)
                                .expect("agent has a cognitive method contract")
                                .declaration
                                .returns,
                        )
                        .expect("output schema serializes"),
                    })
                    .collect();
                Persona {
                    agent_type: d.agent_type,
                    name: d.name,
                    description: d.description,
                    category,
                    operations: d.operations,
                    operation_schemas,
                }
            })
            .collect();
        PersonaState {
            status: "active".to_string(),
            persona_count: personas.len(),
            personas,
        }
    }
}

/// Dispatch persona plugin methods (catalog + execute).
pub async fn dispatch_persona_method(
    method: &str,
    args: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    match method {
        "get_identity" | "GetIdentity" => {
            let agent_type = args
                .get("agent_type")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let persona = PersonaPlugin::live()
                .personas
                .into_iter()
                .find(|p| p.agent_type == agent_type);
            Ok(serde_json::to_value(GetIdentityOutput { persona })?)
        }
        "set_identity" | "SetIdentity" => {
            anyhow::bail!("persona catalog is read-only (code-defined in op-agents)")
        }
        "list_triggers" => {
            let _: super::agent_triggers::ListTriggersInput = serde_json::from_value(args.clone())
                .map_err(|e| anyhow::anyhow!("invalid list_triggers args: {e}"))?;
            let documents = super::runtime_documents::runtime_documents().await?;
            Ok(serde_json::to_value(
                super::agent_triggers::list_triggers(&documents).await?,
            )?)
        }
        "set_trigger" => {
            let input: super::agent_triggers::SetTriggerInput =
                serde_json::from_value(args.clone())
                    .map_err(|e| anyhow::anyhow!("invalid set_trigger args: {e}"))?;
            let documents = super::runtime_documents::runtime_documents().await?;
            Ok(serde_json::to_value(
                super::agent_triggers::set_trigger(&documents, input).await?,
            )?)
        }
        "delete_trigger" => {
            let input: super::agent_triggers::DeleteTriggerInput =
                serde_json::from_value(args.clone())
                    .map_err(|e| anyhow::anyhow!("invalid delete_trigger args: {e}"))?;
            let documents = super::runtime_documents::runtime_documents().await?;
            Ok(serde_json::to_value(
                super::agent_triggers::delete_trigger(&documents, input).await?,
            )?)
        }
        "authenticate" | "Authenticate" => Ok(serde_json::to_value(AuthenticateOutput {
            authenticated: false,
            token: None,
        })?),
        "execute" | "Execute" => {
            let input: ExecuteInput = serde_json::from_value(args.clone())
                .map_err(|e| anyhow::anyhow!("invalid execute args: {e}"))?;
            let mut task = op_agents::AgentTask::new(&input.agent_type, &input.operation);
            if let Some(path) = &input.path {
                task = task.with_path(path);
            }
            let mut arg_obj = serde_json::Map::new();
            if let Some(serde_json::Value::Object(map)) = input.args.clone() {
                arg_obj.extend(map);
            }
            if let Some(query) = &input.query {
                arg_obj.insert("query".into(), serde_json::Value::String(query.clone()));
            }
            if !arg_obj.is_empty() {
                task = task.with_args(&serde_json::Value::Object(arg_obj).to_string());
            }

            let agent =
                op_agents::create_agent(&input.agent_type, format!("persona-{}", input.agent_type))
                    .map_err(anyhow::Error::msg)?;
            match agent.execute(task).await {
                Ok(result) => {
                    let data: serde_json::Value = serde_json::from_str(&result.data)
                        .unwrap_or_else(|_| serde_json::Value::String(result.data.clone()));
                    let metadata = serde_json::to_value(&result.metadata).ok();
                    Ok(serde_json::to_value(ExecuteOutput {
                        success: result.success,
                        agent_type: input.agent_type,
                        operation: result.operation,
                        data,
                        message: metadata
                            .as_ref()
                            .and_then(|m| m.get("message"))
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                        metadata,
                    })?)
                }
                Err(e) => Ok(serde_json::to_value(ExecuteOutput {
                    success: false,
                    agent_type: input.agent_type,
                    operation: input.operation,
                    data: serde_json::Value::Null,
                    message: Some(e),
                    metadata: None,
                })?),
            }
        }
        other => anyhow::bail!("unknown persona method: {other}"),
    }
}

#[async_trait]
impl StatePlugin for PersonaPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(
            persona_schema()
                .subsidiary(|capability| matches!(capability, "persona.execute" | "persona.read")),
        )
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: PLUGIN_NAME.to_string(),
            actions: vec![StateAction::NoOp {
                resource: "personas".to_string(),
            }],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let mut errors = Vec::new();
        for action in &diff.actions {
            match action {
                StateAction::NoOp { .. } => {}
                other => errors.push(format!(
                    "persona catalog is code-defined (op-agents) and read-only; \
                     cannot apply {:?}",
                    other
                )),
            }
        }
        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied: Vec::new(),
            errors,
            checkpoint: None,
        })
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let current = simd_json::serde::to_owned_value(Self::live())?;
        Ok(&current == desired)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: PLUGIN_NAME.to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(Self::live())?,
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

// =============================================================================
// PLUGIN EXIT: publish the single PluginSchema contract
// =============================================================================

pub fn persona_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(PersonaState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.to_string();
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.to_string());

    // GetIdentity method
    schema.methods.insert(
        "get_identity".to_string(),
        method_decl_from_schemars_with_output::<GetIdentityInput, GetIdentityOutput>(
            "get_identity",
            SideEffect::Read,
            true,
            "persona.read",
            "obs.agent.persona.identity.get@v1",
        ),
    );

    // SetIdentity method
    schema.methods.insert(
        "set_identity".to_string(),
        method_decl_from_schemars_with_output::<SetIdentityInput, AckOutput>(
            "set_identity",
            SideEffect::Mutation,
            false,
            "persona.write",
            "mut.agent.persona.identity.set@v1",
        ),
    );

    // Authenticate method
    schema.methods.insert(
        "authenticate".to_string(),
        method_decl_from_schemars_with_output::<AuthenticateInput, AuthenticateOutput>(
            "authenticate",
            SideEffect::Mutation,
            false,
            "persona.write",
            "mut.agent.persona.authenticate@v1",
        ),
    );

    // Execute — run a catalog agent operation (schema-validated entrypoint)
    schema.methods.insert(
        "execute".to_string(),
        method_decl_from_schemars_with_output::<ExecuteInput, ExecuteOutput>(
            "execute",
            SideEffect::Mutation,
            false,
            "persona.execute",
            "mut.agent.persona.execute@v1",
        ),
    );

    // Event triggers (OD-63): durable, revisioned, sealed here.
    {
        use super::agent_triggers::{
            DeleteTriggerInput, DeleteTriggerOutput, ListTriggersInput, ListTriggersOutput,
            SetTriggerInput, SetTriggerOutput,
        };
        schema.methods.insert(
            "list_triggers".to_string(),
            method_decl_from_schemars_with_output::<ListTriggersInput, ListTriggersOutput>(
                "list_triggers",
                SideEffect::Read,
                true,
                "persona.read",
                "obs.agent.persona.triggers.list@v1",
            ),
        );
        schema.methods.insert(
            "set_trigger".to_string(),
            method_decl_from_schemars_with_output::<SetTriggerInput, SetTriggerOutput>(
                "set_trigger",
                SideEffect::Mutation,
                true,
                "persona.write",
                "mut.agent.persona.triggers.set@v1",
            ),
        );
        schema.methods.insert(
            "delete_trigger".to_string(),
            method_decl_from_schemars_with_output::<DeleteTriggerInput, DeleteTriggerOutput>(
                "delete_trigger",
                SideEffect::Mutation,
                true,
                "persona.write",
                "mut.agent.persona.triggers.delete@v1",
            ),
        );
    }

    schema.capabilities.insert(
        "persona.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "persona.read".to_string(),
            description: "Grants: get_identity, list_triggers.".to_string(),
        },
    );
    schema.capabilities.insert(
        "persona.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "persona.write".to_string(),
            description: "Grants: set_identity, authenticate, set_trigger, delete_trigger."
                .to_string(),
        },
    );
    schema.capabilities.insert(
        "persona.execute".to_string(),
        op_state_store::CapabilityDecl {
            id: "persona.execute".to_string(),
            description: "Grants: execute.".to_string(),
        },
    );

    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(PersonaPlugin::new()))
}

#[cfg(test)]
mod methods_tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn identity_lookup_and_execute_use_registered_persona_operations() {
        let identity = dispatch_persona_method("get_identity", &json!({"agent_type":"rust-pro"}))
            .await
            .unwrap();
        assert_eq!(identity["persona"]["agent_type"], "rust-pro");
        assert!(
            identity["persona"]["name"]
                .as_str()
                .unwrap()
                .contains("Rust")
        );
        assert!(
            identity["persona"]["operations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|operation| operation == "check")
        );
        assert!(
            !identity["persona"]["operation_schemas"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let expert =
            dispatch_persona_method("get_identity", &json!({"agent_type":"backend-architect"}))
                .await
                .unwrap();
        assert!(
            expert["persona"]["operations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|operation| operation == "consult")
        );
        let query = "How should API design handle retries?";
        let executed = dispatch_persona_method(
            "execute",
            &json!({
                "agent_type":"backend-architect", "operation":"consult", "query":query
            }),
        )
        .await
        .unwrap();
        assert_eq!(executed["success"], false);
        assert_eq!(executed["agent_type"], "backend-architect");
        assert_eq!(executed["operation"], "consult");
        assert!(
            executed["message"]
                .as_str()
                .unwrap()
                .contains("authenticated")
        );
        let unknown =
            dispatch_persona_method("get_identity", &json!({"agent_type":"absent-persona"}))
                .await
                .unwrap();
        assert_eq!(unknown["persona"], serde_json::Value::Null);
        assert!(
            dispatch_persona_method(
                "execute",
                &json!({
                    "agent_type":"absent-persona", "operation":"consult", "query":query
                })
            )
            .await
            .is_err()
        );
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "persona",
        contract_sha256: "f34440cbe7c9ff8828f56073d6efc6545a2906569f54e6f171af17d42c5c7e96",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["enumerations_sets_choice","security_secrets_cryptography","identifiers_references","coding_vcs_software_architecture","networking_infrastructure_systems","ai_search_analytics","text_markup_structured_content","quantities","temporal_date_time","workflow_distributed_systems_orchestration"],"types":["enum","version","record_ref","agent_ref","method_ref","file_path","explanation","name","session_ref","prompt","limit","duration","slug","secret_token","display_text","count","state"],"restricted_reasons":["secret","recorded_content"],"labels":[
{"run":0,"secret":["yes",470,"contents"],"personal":["no",730,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:authenticate#/methods/authenticate/args"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:authenticate#/methods/authenticate/args/properties/agent_type"]},
{"run":0,"secret":["yes",850,"contents"],"personal":["no",460,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials"]},
{"run":0,"category":1,"secret":["yes",570,"tiebreak"],"personal":["no",380,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials/additionalProperties"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",180,"contents"],"restricted":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",140,"schema"],"restricted":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/expected_revision"]},
{"run":0,"category":2,"type":[2,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/trigger_id"]},
{"run":0,"secret":["unresolved",120,"contents"],"personal":["unresolved",340,"contents"],"restricted":"unresolved","targets":["method_input:execute#/methods/execute/args"]},
{"run":0,"category":2,"type":[3,850],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:execute#/methods/execute/args/properties/agent_type"]},
{"run":0,"secret":["no",60,"model"],"personal":["no",110,"model"],"restricted":"unresolved","targets":["method_input:execute#/methods/execute/args/properties/args"]},
{"run":0,"category":3,"type":[4,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:execute#/methods/execute/args/properties/operation"]},
{"run":0,"category":4,"type":[5,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:execute#/methods/execute/args/properties/path"]},
{"run":0,"category":5,"secret":["no",20,"model"],"personal":["no",290,"model"],"restricted":"unresolved","targets":["method_input:execute#/methods/execute/args/properties/query"]},
{"run":0,"secret":["unresolved",140,"contents"],"personal":["unresolved",870,"contents"],"restricted":"unresolved","targets":["method_input:get_identity#/methods/get_identity/args"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",10,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:get_identity#/methods/get_identity/args/properties/agent_type"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",320,"contents"],"restricted":"unresolved","targets":["method_input:list_triggers#/methods/list_triggers/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",140,"schema"],"restricted":"no","targets":["method_input:list_triggers#/methods/list_triggers/args/additionalProperties"]},
{"run":0,"secret":["unresolved",360,"contents"],"personal":["unresolved",940,"contents"],"restricted":"unresolved","targets":["method_input:set_identity#/methods/set_identity/args"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:set_identity#/methods/set_identity/args/properties/agent_type"]},
{"run":0,"category":6,"type":[6,970],"secret":["no",10,"panel"],"personal":["no",380,"panel"],"restricted":"no","targets":["method_input:set_identity#/methods/set_identity/args/properties/description"]},
{"run":0,"category":2,"type":[7,780],"secret":["no",10,"panel"],"personal":["no",610,"panel"],"restricted":"no","targets":["method_input:set_identity#/methods/set_identity/args/properties/name"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",440,"contents"],"restricted":"yes","reasons":[1],"targets":["method_input:set_trigger#/methods/set_trigger/args"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",120,"contents"],"restricted":"yes","reasons":[1],"targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",120,"schema"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/additionalProperties","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/additionalProperties","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/additionalProperties"]},
{"run":0,"category":2,"type":[8,980],"secret":["no",190,"panel"],"personal":["no",620,"panel"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/agent_session_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/agent_session_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/agent_session_id"]},
{"run":0,"category":3,"type":[4,990],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods"]},
{"run":0,"category":3,"type":[4,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods/items","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods/items","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods/items"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/enabled","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/enabled","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/enabled"]},
{"run":0,"category":5,"type":[9,890],"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"yes","reasons":[1],"targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/instructions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/instructions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/instructions"]},
{"run":0,"category":7,"type":[10,840],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_actions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_actions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_actions"]},
{"run":0,"category":7,"type":[10,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_payload_bytes","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_payload_bytes","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_payload_bytes"]},
{"run":0,"category":8,"type":[11,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/timeout_ms","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/timeout_ms","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/timeout_ms"]},
{"run":0,"category":9,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/topic_filter","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/topic_filter","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/topic_filter"]},
{"run":0,"category":2,"type":[12,880],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/trigger_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/trigger_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/trigger_id"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",190,"schema"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/properties/expected_revision"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",120,"contents"],"restricted":"yes","reasons":[1],"targets":["method_input:set_trigger#/methods/set_trigger/args/properties/trigger"]},
{"run":0,"secret":["yes",470,"contents"],"personal":["no",830,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:authenticate#/methods/authenticate/returns"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_result:authenticate#/methods/authenticate/returns/properties/authenticated"]},
{"run":0,"category":1,"type":[13,1000],"secret":["yes",990,"panel"],"personal":["no",420,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:authenticate#/methods/authenticate/returns/properties/token"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",210,"contents"],"restricted":"unresolved","targets":["method_result:delete_trigger#/methods/delete_trigger/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/deleted"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/revision"]},
{"run":0,"secret":["unresolved",210,"contents"],"personal":["unresolved",370,"contents"],"restricted":"unresolved","targets":["method_result:execute#/methods/execute/returns"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:execute#/methods/execute/returns/properties/agent_type"]},
{"run":0,"secret":["no",210,"panel"],"personal":["no",290,"panel"],"restricted":"unresolved","targets":["method_result:execute#/methods/execute/returns/properties/data"]},
{"run":0,"category":6,"secret":["no",40,"model"],"personal":["no",120,"model"],"restricted":"no","targets":["method_result:execute#/methods/execute/returns/properties/message"]},
{"run":0,"secret":["no",60,"model"],"personal":["no",280,"model"],"restricted":"unresolved","targets":["method_result:execute#/methods/execute/returns/properties/metadata"]},
{"run":0,"category":3,"type":[4,890],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:execute#/methods/execute/returns/properties/operation"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:execute#/methods/execute/returns/properties/success"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",950,"contents"],"restricted":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",520,"contents"],"restricted":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona"]},
{"run":0,"category":0,"type":[0,720],"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/agent_type","state#/fields/personas/field_type/array/object/agent_type"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/category"]},
{"run":0,"category":6,"type":[6,990],"secret":["no",10,"panel"],"personal":["no",480,"panel"],"restricted":"no","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/description","state#/fields/personas/field_type/array/object/description"]},
{"run":0,"category":6,"type":[14,820],"secret":["no",0,"panel"],"personal":["no",490,"panel"],"restricted":"no","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/name","state#/fields/personas/field_type/array/object/name"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations","state#/fields/personas/field_type/array/object/operations"]},
{"run":0,"category":3,"type":[4,900],"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations/items"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",210,"contents"],"restricted":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema"]},
{"run":0,"category":6,"type":[6,980],"secret":["no",10,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/description"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/input_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/input_schema"]},
{"run":0,"category":2,"type":[7,800],"secret":["no",10,"panel"],"personal":["no",650,"panel"],"restricted":"no","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/name"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/output_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/output_schema"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",920,"contents"],"restricted":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",900,"contents"],"restricted":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/0"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",140,"schema"],"restricted":"no","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/1"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",180,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_triggers#/methods/list_triggers/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",100,"schema"],"restricted":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/additionalProperties"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/revision"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers/items"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:set_identity#/methods/set_identity/returns"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:set_identity#/methods/set_identity/returns/properties/success"]},
{"run":0,"secret":["no",190,"contents"],"personal":["no",310,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:set_trigger#/methods/set_trigger/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",140,"schema"],"restricted":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/created"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/revision"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/trigger"]},
{"run":0,"category":7,"type":[15,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/persona_count"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",380,"contents"],"restricted":"unresolved","targets":["state#/fields/personas"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",600,"contents"],"restricted":"unresolved","targets":["state#/fields/personas/field_type/array"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/personas/field_type/array/object/category"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/personas/field_type/array/object/operation_schemas"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",160,"contents"],"restricted":"unresolved","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array"]},
{"run":0,"category":6,"type":[6,980],"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/description"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/name"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["state#/fields/personas/field_type/array/object/operations/field_type/array"]},
{"run":0,"category":0,"type":[16,720],"secret":["no",10,"model"],"personal":["no",150,"model"],"restricted":"no","targets":["state#/fields/status"]}
]}"####,
    }
}
// End source-owned Jev field context.
