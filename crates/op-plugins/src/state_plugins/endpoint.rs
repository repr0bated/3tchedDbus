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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98cd4eaeebf6b19cefa84ef9b329f8bd3e0b8b1e60fd5a5259c0ff1582905a5f","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Declared endpoints.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3538134377cb980999d1621b89cfd79e3c1a2b1966619ac45d5ca63a146df2c","st":[57,390,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Exact endpoint declaration to look up, add or remove. Registration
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
"group#98cd4eaeebf6b19cefa84ef9b329f8bd3e0b8b1e60fd5a5259c0ff1582905a5f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98cd4eaeebf6b19cefa84ef9b329f8bd3e0b8b1e60fd5a5259c0ff1582905a5f","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/endpoints"]},
"group#a3538134377cb980999d1621b89cfd79e3c1a2b1966619ac45d5ca63a146df2c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3538134377cb980999d1621b89cfd79e3c1a2b1966619ac45d5ca63a146df2c","st":[57,390,3],"unstructured":"yes","targets":["method_input:add_endpoint#/methods/add_endpoint/args/properties/endpoint","method_input:get_endpoint#/methods/get_endpoint/args/properties/endpoint","method_input:remove_endpoint#/methods/remove_endpoint/args/properties/endpoint"]},
"group#c7013c8f45f7b3e0d015ee4cbb6ba96d75a61d4cc9c1e1ad530c79b92dbae296":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7013c8f45f7b3e0d015ee4cbb6ba96d75a61d4cc9c1e1ad530c79b92dbae296","st":[66,590,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/array"]},
"group#e97de6d5729a35ded462fdd054ddec6d919c06ac76c5a1b9ab4ea2aa07b065fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[50,950],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e97de6d5729a35ded462fdd054ddec6d919c06ac76c5a1b9ab4ea2aa07b065fd","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_endpoint#/methods/add_endpoint/args"]},
"group#36669a67cdce91daa3f5cabad1eadd56b811da32bdef010a20c9af3f6b73fbb1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[40,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36669a67cdce91daa3f5cabad1eadd56b811da32bdef010a20c9af3f6b73fbb1","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_endpoint#/methods/add_endpoint/args/additionalProperties"]},
"group#316ca3e9acd81cc9a12e095e1c93848114d6fcae3a7facfe977ce4804c70cfd3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"316ca3e9acd81cc9a12e095e1c93848114d6fcae3a7facfe977ce4804c70cfd3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_endpoint#/methods/add_endpoint/returns"]},
"group#40402ce40df0e129bed8cf1de1efe997bfaec7179f9102b813e75f4a08d20acf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[40,960],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40402ce40df0e129bed8cf1de1efe997bfaec7179f9102b813e75f4a08d20acf","st":[71,430,3],"unstructured":"yes","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/endpoint"]},
"group#8fc1d7369c53bb866ed73d71245cea8e034798fc50183462a056bc9ffa7737a9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8fc1d7369c53bb866ed73d71245cea8e034798fc50183462a056bc9ffa7737a9","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/present"]},
"group#6c89e2e6e29054a44a86018f65cea9a7555c96690cb61bc23641d15404da1244":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c89e2e6e29054a44a86018f65cea9a7555c96690cb61bc23641d15404da1244","st":[76,790,3],"unstructured":"no","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/revision"]},
"group#85a7a8e35c3411bf1426faf8c495e51512adcc2179fb2d521f3866314a2d6f5e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"85a7a8e35c3411bf1426faf8c495e51512adcc2179fb2d521f3866314a2d6f5e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_endpoint#/methods/get_endpoint/args"]},
"group#65bd71789aec41f710846fcaab9209427660e1aa3a31975b94be6b8ed48d5827":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65bd71789aec41f710846fcaab9209427660e1aa3a31975b94be6b8ed48d5827","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_endpoint#/methods/get_endpoint/args/additionalProperties"]},
"group#95ee46c46016004c1c8cdcf6d40aba301b3358fff24b94e923ab01a31a7e1b41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"95ee46c46016004c1c8cdcf6d40aba301b3358fff24b94e923ab01a31a7e1b41","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_endpoint#/methods/get_endpoint/returns"]},
"group#e688d54a7c758284b6ec69292bca65b710137cf0f838dad4b6d3a0182a6ec23e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e688d54a7c758284b6ec69292bca65b710137cf0f838dad4b6d3a0182a6ec23e","st":[71,420,3],"unstructured":"yes","targets":["method_result:get_endpoint#/methods/get_endpoint/returns/properties/endpoint"]},
"group#40368ad27544408a34d7b1450bb887b1ca13d1e9ed793709cb8db7d2e4965f07":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40368ad27544408a34d7b1450bb887b1ca13d1e9ed793709cb8db7d2e4965f07","st":[40,1000,2],"unstructured":"no","targets":["method_input:list_endpoints#/methods/list_endpoints/args"]},
"group#a30bc1af7f45c69994e84804ea6621bcfea828b2b73e5410c30acf729b1004f2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a30bc1af7f45c69994e84804ea6621bcfea828b2b73e5410c30acf729b1004f2","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns"]},
"group#d715ac74a8112493aba815e23fda56b92aa1c965e33bb6ecc2d7b06a9084ae46":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d715ac74a8112493aba815e23fda56b92aa1c965e33bb6ecc2d7b06a9084ae46","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns/properties/endpoints"]},
"group#4d365911e06b677313f3e038b01bfd074de5cc5710b927a8b7626975b1a4ccec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d365911e06b677313f3e038b01bfd074de5cc5710b927a8b7626975b1a4ccec","st":[71,390,3],"unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns/properties/endpoints/items"]},
"group#afe1ec278c5be81e052bc3caf85adcfaef6cbe9c442c679dc7fb2616b85ee6dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"afe1ec278c5be81e052bc3caf85adcfaef6cbe9c442c679dc7fb2616b85ee6dc","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_endpoint#/methods/remove_endpoint/args"]},
"group#c862176a6961ab8dff408b09218d896610762f061507ee8c04f478ae8fada61a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c862176a6961ab8dff408b09218d896610762f061507ee8c04f478ae8fada61a","st":[58,1000,2],"unstructured":"no","targets":["method_input:remove_endpoint#/methods/remove_endpoint/args/additionalProperties"]},
"group#4685457b7835ccaa2ac90c2db092432a14c0a1715cf8d0137ce8a80462ac6d8a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4685457b7835ccaa2ac90c2db092432a14c0a1715cf8d0137ce8a80462ac6d8a","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns"]},
"group#fcb12707336f425ba01eeff67a3984c3586b32bbc2809702ac08bbc1a8e7110a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcb12707336f425ba01eeff67a3984c3586b32bbc2809702ac08bbc1a8e7110a","st":[71,540,3],"unstructured":"yes","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/endpoint"]},
"group#d7aee387b6332e1b1ae79768e1943034183f73868aba05a27a1ea0369bcf1f08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7aee387b6332e1b1ae79768e1943034183f73868aba05a27a1ea0369bcf1f08","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/present"]},
"group#a933e0ad89cdd1a4f2fef7af563806baa3fe0c19a3446355e016d8b34a799e7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a933e0ad89cdd1a4f2fef7af563806baa3fe0c19a3446355e016d8b34a799e7a","st":[76,690,3],"unstructured":"no","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
