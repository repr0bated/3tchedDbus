use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::json;
use simd_json::prelude::*;

/// Endpoint declaration state.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.endpoint.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct EndpointState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86d8aec0d4bb3a7a13422321f63a45d481ab746156b6115eb6ce0a3aaceaa83d","unstructured":"yes"} */ /// Declared endpoints.
    #[serde(default)]
    #[schemars(
        description = "Declared endpoints",
        example = &["192.168.1.100:8080"],
        extend("x-oscal-subid" = "exp.service.endpoint.endpoints.render@v1")
    )]
    pub endpoints: Vec<String>,
}

pub struct EndpointPlugin;

impl Default for EndpointPlugin {
    fn default() -> Self {
        Self
    }
}

impl EndpointPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndpointInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00e94a3db12330ccc4f96f8b852da9788242fe08eb26164ff319299852cc9d73","unstructured":"yes"} */ /// Exact endpoint declaration to look up, add or remove. Registration
    /// records a declaration; it does not open a listener or route traffic.
    pub endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ListEndpointsOutput {
    pub endpoints: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetEndpointOutput {
    pub endpoint: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EndpointRegistrationOutput {
    pub endpoint: String,
    pub present: bool,
    pub revision: u64,
}

fn endpoint_state(value: Option<serde_json::Value>) -> Result<EndpointState> {
    value
        .map(serde_json::from_value)
        .transpose()
        .map(|s| s.unwrap_or_default())
        .map_err(Into::into)
}

fn checked_endpoint(args: &serde_json::Value) -> Result<String> {
    let input: EndpointInput = serde_json::from_value(args.clone())?;
    anyhow::ensure!(
        !input.endpoint.is_empty()
            && input.endpoint.len() <= 2048
            && input.endpoint.trim() == input.endpoint
            && !input.endpoint.chars().any(char::is_control),
        "endpoint must be a nonempty declaration without surrounding whitespace or control characters"
    );
    Ok(input.endpoint)
}

pub async fn dispatch_endpoint_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let store = super::runtime_documents::runtime_documents().await?;
    dispatch_endpoint_with_store(&store, method, args).await
}

pub async fn dispatch_endpoint_with_store(
    store: &super::runtime_documents::RuntimeDocuments,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "list_endpoints" => {
            let mut state = endpoint_state(store.read("endpoint").await?.map(|r| r.document))?;
            state.endpoints.sort();
            Ok(serde_json::to_value(ListEndpointsOutput {
                endpoints: state.endpoints,
            })?)
        }
        "get_endpoint" => {
            let endpoint = checked_endpoint(args)?;
            let state = endpoint_state(store.read("endpoint").await?.map(|r| r.document))?;
            Ok(serde_json::to_value(GetEndpointOutput {
                endpoint: state.endpoints.into_iter().find(|item| item == &endpoint),
            })?)
        }
        "add_endpoint" | "remove_endpoint" => {
            let endpoint = checked_endpoint(args)?;
            let key = endpoint.clone();
            let add = method == "add_endpoint";
            let row = store
                .update("endpoint", move |old| {
                    let mut state = endpoint_state(old)?;
                    if add {
                        state.endpoints.push(key);
                    } else {
                        state.endpoints.retain(|item| item != &key);
                    }
                    state.endpoints.sort();
                    state.endpoints.dedup();
                    Ok(serde_json::to_value(state)?)
                })
                .await?;
            let state = endpoint_state(Some(row.document))?;
            Ok(serde_json::to_value(EndpointRegistrationOutput {
                present: state.endpoints.contains(&endpoint),
                endpoint,
                revision: row.revision,
            })?)
        }
        _ => anyhow::bail!("unknown endpoint method '{method}'"),
    }
}

#[async_trait]
impl StatePlugin for EndpointPlugin {
    fn name(&self) -> &str {
        "endpoint"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(
            endpoint_schema()
                .subsidiary(|capability| matches!(capability, "endpoint.invoke" | "endpoint.read")),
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
            state_snapshot: Value::null(),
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

/// Derived `endpoint` schema from the `EndpointState` struct.
pub fn endpoint_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(EndpointState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "endpoint",
        "2.0.0",
        "Endpoint configuration",
        &root,
    );

    // Add methods
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    schema.methods.insert(
        "list_endpoints".to_string(),
        method_decl_from_schemars_with_output::<(), ListEndpointsOutput>(
            "list_endpoints",
            SideEffect::Read,
            true,
            "endpoint.read",
            "obs.service.endpoint.list@v1",
        ),
    );
    schema.methods.insert(
        "get_endpoint".to_string(),
        method_decl_from_schemars_with_output::<EndpointInput, GetEndpointOutput>(
            "get_endpoint",
            SideEffect::Read,
            true,
            "endpoint.read",
            "obs.service.endpoint.get@v1",
        ),
    );
    schema.methods.insert(
        "add_endpoint".to_string(),
        method_decl_from_schemars_with_output::<EndpointInput, EndpointRegistrationOutput>(
            "add_endpoint",
            SideEffect::Mutation,
            false,
            "endpoint.invoke",
            "mut.service.endpoint.add@v1",
        ),
    );
    schema.methods.insert(
        "remove_endpoint".to_string(),
        method_decl_from_schemars_with_output::<EndpointInput, EndpointRegistrationOutput>(
            "remove_endpoint",
            SideEffect::Mutation,
            true,
            "endpoint.invoke",
            "mut.service.endpoint.remove@v1",
        ),
    );

    schema.capabilities.insert(
        "endpoint.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "endpoint.read".to_string(),
            description: "Grants: list_endpoints, get_endpoint.".to_string(),
        },
    );
    schema.capabilities.insert(
        "endpoint.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "endpoint.invoke".to_string(),
            description: "Grants: add_endpoint, remove_endpoint.".to_string(),
        },
    );

    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_is_schemars_seeded_and_typed() {
        let schema = endpoint_schema();
        assert_eq!(schema.name, "endpoint");
        assert_eq!(schema.version, "2.0.0");
        assert!(schema.fields.contains_key("endpoints"));
        assert!(schema.methods.contains_key("list_endpoints"));
        assert!(schema.methods.contains_key("get_endpoint"));
        assert!(schema.methods.contains_key("add_endpoint"));
        assert!(schema.methods.contains_key("remove_endpoint"));
    }

    /// Every `x-oscal-subid` annotation in the derived schema must be a valid
    /// OSCAL subid according to the canonical taxonomy.
    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(EndpointState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        assert!(!subids.is_empty(), "expected at least one subid");
        for subid in subids {
            crate::state_plugins::common::oscal::validate_subid(&subid)
                .unwrap_or_else(|e| panic!("invalid subid {subid}: {e}"));
        }
    }

    fn collect_subids(value: &serde_json::Value, out: &mut Vec<String>) {
        if let serde_json::Value::Object(map) = value {
            if let Some(subid) = map.get("x-oscal-subid").and_then(|v| v.as_str()) {
                out.push(subid.to_string());
            }
            for v in map.values() {
                collect_subids(v, out);
            }
        } else if let serde_json::Value::Array(arr) = value {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }

    #[tokio::test]
    async fn registration_lookup_and_removal_use_committed_state() {
        use serde_json::json;
        let store = super::super::runtime_documents::RuntimeDocuments::new(
            op_cozo_store::CozoGraphShuttle::new_in_memory().unwrap(),
        );
        let input = json!({"endpoint":"example.test:8080"});
        assert_eq!(
            dispatch_endpoint_with_store(&store, "get_endpoint", &input)
                .await
                .unwrap()["endpoint"],
            serde_json::Value::Null
        );
        assert_eq!(
            dispatch_endpoint_with_store(&store, "add_endpoint", &input)
                .await
                .unwrap()["present"],
            true
        );
        dispatch_endpoint_with_store(&store, "add_endpoint", &input)
            .await
            .unwrap();
        assert_eq!(
            dispatch_endpoint_with_store(&store, "list_endpoints", &json!({}))
                .await
                .unwrap()["endpoints"],
            json!(["example.test:8080"])
        );
        assert_eq!(
            dispatch_endpoint_with_store(&store, "get_endpoint", &input)
                .await
                .unwrap()["endpoint"],
            "example.test:8080"
        );
        assert!(
            dispatch_endpoint_with_store(&store, "remove_endpoint", &json!({}))
                .await
                .is_err()
        );
        assert_eq!(
            dispatch_endpoint_with_store(&store, "remove_endpoint", &input)
                .await
                .unwrap()["present"],
            false
        );
        assert_eq!(
            dispatch_endpoint_with_store(&store, "list_endpoints", &json!({}))
                .await
                .unwrap()["endpoints"],
            json!([])
        );
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("endpoint", |_ctx| std::sync::Arc::new(EndpointPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "endpoint",
        contract_sha256: "29c1b64add7e87aca50ccb0aaef867d58db5c06120ba5dcc01829448527ed662",
        annotations_json: r####"{
"group#86d8aec0d4bb3a7a13422321f63a45d481ab746156b6115eb6ce0a3aaceaa83d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86d8aec0d4bb3a7a13422321f63a45d481ab746156b6115eb6ce0a3aaceaa83d","unstructured":"yes","targets":["state#/fields/endpoints"]},
"group#00e94a3db12330ccc4f96f8b852da9788242fe08eb26164ff319299852cc9d73":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00e94a3db12330ccc4f96f8b852da9788242fe08eb26164ff319299852cc9d73","unstructured":"yes","targets":["method_input:add_endpoint#/methods/add_endpoint/args/properties/endpoint","method_input:get_endpoint#/methods/get_endpoint/args/properties/endpoint","method_input:remove_endpoint#/methods/remove_endpoint/args/properties/endpoint"]},
"group#01b3bffffa6f848ff2efed042e29d0992a9249752ee8d0f5ebc69cf93ad8f790":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01b3bffffa6f848ff2efed042e29d0992a9249752ee8d0f5ebc69cf93ad8f790","unstructured":"yes","targets":["state#/fields/endpoints/field_type/array"]},
"group#bd25877851c8c6cbb953633e44e94fc35bdf1710574d72251295b5040c0d412a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[50,950],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bd25877851c8c6cbb953633e44e94fc35bdf1710574d72251295b5040c0d412a","unstructured":"yes","targets":["method_input:add_endpoint#/methods/add_endpoint/args"]},
"group#175f5a1dfbf6bc3ffe2e4f05987fe089e6ceabc9d901c3ce05b402f9f07d4155":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[40,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"175f5a1dfbf6bc3ffe2e4f05987fe089e6ceabc9d901c3ce05b402f9f07d4155","unstructured":"no","targets":["method_input:add_endpoint#/methods/add_endpoint/args/additionalProperties"]},
"group#6652d527e4fd79b0fa320ce215217550e80b4b56ec4ad20f23d7828384d634e1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6652d527e4fd79b0fa320ce215217550e80b4b56ec4ad20f23d7828384d634e1","unstructured":"yes","targets":["method_result:add_endpoint#/methods/add_endpoint/returns"]},
"group#e4f9271c209649f5ad4fd78f0c97cb80dd4e8f0328c1a0155201eb29cca01bc7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[40,960],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4f9271c209649f5ad4fd78f0c97cb80dd4e8f0328c1a0155201eb29cca01bc7","unstructured":"yes","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/endpoint"]},
"group#c3ee2e64bf8f7028c86cd70e2e28f4ae2bba61b1e8759f6e1a0813c8aabfa74f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c3ee2e64bf8f7028c86cd70e2e28f4ae2bba61b1e8759f6e1a0813c8aabfa74f","unstructured":"no","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/present"]},
"group#90c30b6d0457faf60c023d0b5aa3cfbf4552550cd0efc82c6a91261261467b55":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90c30b6d0457faf60c023d0b5aa3cfbf4552550cd0efc82c6a91261261467b55","unstructured":"no","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/revision"]},
"group#fbb986dc0045a43eeda57156409e1e6add732489c6095f6e09cf51d75a2e3aea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fbb986dc0045a43eeda57156409e1e6add732489c6095f6e09cf51d75a2e3aea","unstructured":"yes","targets":["method_input:get_endpoint#/methods/get_endpoint/args"]},
"group#7443451759c2d626266b01c387f333852091cd879ce923d93eb40ef0bf7e3c32":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7443451759c2d626266b01c387f333852091cd879ce923d93eb40ef0bf7e3c32","unstructured":"no","targets":["method_input:get_endpoint#/methods/get_endpoint/args/additionalProperties"]},
"group#755dc648748155d277678012436172b382c28088ecb923873c9878d593743603":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"755dc648748155d277678012436172b382c28088ecb923873c9878d593743603","unstructured":"yes","targets":["method_result:get_endpoint#/methods/get_endpoint/returns"]},
"group#3cc1882156f6b74dcb59bdedca3c1c0a0c039ba1cb66875ff9f76d4db30d5153":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cc1882156f6b74dcb59bdedca3c1c0a0c039ba1cb66875ff9f76d4db30d5153","unstructured":"yes","targets":["method_result:get_endpoint#/methods/get_endpoint/returns/properties/endpoint"]},
"group#2e23bddfc4d44338343ff5a1d66ea4ca6e1d519fa371e0b91d734ae43d7c5548":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e23bddfc4d44338343ff5a1d66ea4ca6e1d519fa371e0b91d734ae43d7c5548","unstructured":"no","targets":["method_input:list_endpoints#/methods/list_endpoints/args"]},
"group#581ed5f089ee8ad331ec23fcd028b82b396330e89441375db99ff3a20e87cab5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"581ed5f089ee8ad331ec23fcd028b82b396330e89441375db99ff3a20e87cab5","unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns"]},
"group#ef70f3199668346634c2c916bf6c1652e09fed2f068291e652f8edf7a3c9c6dd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ef70f3199668346634c2c916bf6c1652e09fed2f068291e652f8edf7a3c9c6dd","unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns/properties/endpoints"]},
"group#eb3e7c20ce25a442661cb3121089aa0d9fd00d49b26ae45f5c8c1765a980d2ac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb3e7c20ce25a442661cb3121089aa0d9fd00d49b26ae45f5c8c1765a980d2ac","unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns/properties/endpoints/items"]},
"group#76dc64f492bd4aae5c5c1d325d3b88aba62288f06efb64c11405ffc0c6ca0439":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76dc64f492bd4aae5c5c1d325d3b88aba62288f06efb64c11405ffc0c6ca0439","unstructured":"yes","targets":["method_input:remove_endpoint#/methods/remove_endpoint/args"]},
"group#829e9e3312bcdfefc780c9a56528ca5195a7cd9b212e15405942ae98f3627e05":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"829e9e3312bcdfefc780c9a56528ca5195a7cd9b212e15405942ae98f3627e05","unstructured":"no","targets":["method_input:remove_endpoint#/methods/remove_endpoint/args/additionalProperties"]},
"group#457d47ce642f98672d17318362fae81e1b02035be3112bf2baed77f4c4d7593f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"457d47ce642f98672d17318362fae81e1b02035be3112bf2baed77f4c4d7593f","unstructured":"unresolved","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns"]},
"group#2be78a8f6f3db757eb4eace7fb96691343955b958a9974564027896b1380f120":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2be78a8f6f3db757eb4eace7fb96691343955b958a9974564027896b1380f120","unstructured":"yes","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/endpoint"]},
"group#ef49cae7fc9f9541bdcea793c93755f7a2a386426e22c1b97cc7bdb6cf66ff9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef49cae7fc9f9541bdcea793c93755f7a2a386426e22c1b97cc7bdb6cf66ff9d","unstructured":"no","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/present"]},
"group#4bbcc6a473e15e26e5e7252e24611296f00c8d0b4a332272a869d9a045f69c07":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4bbcc6a473e15e26e5e7252e24611296f00c8d0b4a332272a869d9a045f69c07","unstructured":"no","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
