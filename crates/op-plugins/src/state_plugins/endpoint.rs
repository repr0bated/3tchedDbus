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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e53989e28ce59a76ffeee1ff7731cf3a4ed9e74fc7799d98a45a9208be25f150","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Declared endpoints.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c5e417f0792f77cdcb3d0aa9ae5c6035ec483a4fb7476a643f21df7bb6b4318","st":[57,390,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Exact endpoint declaration to look up, add or remove. Registration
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
"group#e53989e28ce59a76ffeee1ff7731cf3a4ed9e74fc7799d98a45a9208be25f150":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e53989e28ce59a76ffeee1ff7731cf3a4ed9e74fc7799d98a45a9208be25f150","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/endpoints"]},
"group#1c5e417f0792f77cdcb3d0aa9ae5c6035ec483a4fb7476a643f21df7bb6b4318":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c5e417f0792f77cdcb3d0aa9ae5c6035ec483a4fb7476a643f21df7bb6b4318","st":[57,390,3],"unstructured":"yes","targets":["method_input:add_endpoint#/methods/add_endpoint/args/properties/endpoint","method_input:get_endpoint#/methods/get_endpoint/args/properties/endpoint","method_input:remove_endpoint#/methods/remove_endpoint/args/properties/endpoint"]},
"group#a51f06b23870575e00d9d1c12b4890b8ab9ec9a234e0cf4ce002477ae879d177":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a51f06b23870575e00d9d1c12b4890b8ab9ec9a234e0cf4ce002477ae879d177","st":[66,590,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/array"]},
"group#ba1f38e5de299a0c2b19d923a0c85f4e89ae6c0b6993538a875176689de37686":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[50,950],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba1f38e5de299a0c2b19d923a0c85f4e89ae6c0b6993538a875176689de37686","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_endpoint#/methods/add_endpoint/args"]},
"group#34ecc2cd7c3d1f1cd46eb2aa0e2dd311c50197b5818d8b996019fe4faed8a0a6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[40,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"34ecc2cd7c3d1f1cd46eb2aa0e2dd311c50197b5818d8b996019fe4faed8a0a6","st":[58,1000,2],"unstructured":"no","targets":["method_input:add_endpoint#/methods/add_endpoint/args/additionalProperties"]},
"group#c6c5362da4619dc55544355cdcc39d1fbca361c18319cc21d347749798275709":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c6c5362da4619dc55544355cdcc39d1fbca361c18319cc21d347749798275709","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_endpoint#/methods/add_endpoint/returns"]},
"group#5277c6f05eec69f814d171abbad67210a3330e8ad1c6f7840c601ae66bd1bb07":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[40,960],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5277c6f05eec69f814d171abbad67210a3330e8ad1c6f7840c601ae66bd1bb07","st":[71,430,3],"unstructured":"yes","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/endpoint"]},
"group#8d572264a5e16257d94d11ddd33dcd3aef14be439561e72aa5fcd68ce7373992":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8d572264a5e16257d94d11ddd33dcd3aef14be439561e72aa5fcd68ce7373992","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/present"]},
"group#0f16cd73a03c830d1cfc3714a1c6f31cad701825e2cfec8f68391957a623deea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[10,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f16cd73a03c830d1cfc3714a1c6f31cad701825e2cfec8f68391957a623deea","st":[76,790,3],"unstructured":"no","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/revision"]},
"group#44403d63c46ab10f8aad9afdbf7f11a59b9d09fb6b67ef449159e962573ea9ab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44403d63c46ab10f8aad9afdbf7f11a59b9d09fb6b67ef449159e962573ea9ab","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_endpoint#/methods/get_endpoint/args"]},
"group#0a732e7e809d6286927538f50a0318e295462a201312682e955928b03c3db00f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a732e7e809d6286927538f50a0318e295462a201312682e955928b03c3db00f","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_endpoint#/methods/get_endpoint/args/additionalProperties"]},
"group#be71937ea00e61c30befe6690ef38c3d5d86ba81a49a61baeb8da9af14d3a2c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"be71937ea00e61c30befe6690ef38c3d5d86ba81a49a61baeb8da9af14d3a2c0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_endpoint#/methods/get_endpoint/returns"]},
"group#6bd67801d884d44a404cca1dda8eec2110172800bd43beaf3e03cc8255be5a6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bd67801d884d44a404cca1dda8eec2110172800bd43beaf3e03cc8255be5a6a","st":[71,420,3],"unstructured":"yes","targets":["method_result:get_endpoint#/methods/get_endpoint/returns/properties/endpoint"]},
"group#604c87b76b455d4c9f01db094905fd7ee63c1349541d64f3dd86615de16e51f8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"604c87b76b455d4c9f01db094905fd7ee63c1349541d64f3dd86615de16e51f8","st":[40,1000,2],"unstructured":"no","targets":["method_input:list_endpoints#/methods/list_endpoints/args"]},
"group#99a972da82ea09e4c5fa338ceec80c32582f978c792b30941700b1858cd4990e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"99a972da82ea09e4c5fa338ceec80c32582f978c792b30941700b1858cd4990e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns"]},
"group#a5c21f9fbb44cfe6c1240cda1a5734d8dc889bed2935d3e6d6310aec889e0f30":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a5c21f9fbb44cfe6c1240cda1a5734d8dc889bed2935d3e6d6310aec889e0f30","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns/properties/endpoints"]},
"group#6b28aee5003605c0b553e80c284ab49082684787898de293a7a4589d1e1c7361":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b28aee5003605c0b553e80c284ab49082684787898de293a7a4589d1e1c7361","st":[71,390,3],"unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns/properties/endpoints/items"]},
"group#b87e6134b5427dc1b853fa5b54655d6b61249be7874254a4e8b4b06ca522c454":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b87e6134b5427dc1b853fa5b54655d6b61249be7874254a4e8b4b06ca522c454","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_endpoint#/methods/remove_endpoint/args"]},
"group#74ccf190aacb4aedf6359b75ac1eb5d7f8770e3cf1adec47602e0b2c06075108":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74ccf190aacb4aedf6359b75ac1eb5d7f8770e3cf1adec47602e0b2c06075108","st":[58,1000,2],"unstructured":"no","targets":["method_input:remove_endpoint#/methods/remove_endpoint/args/additionalProperties"]},
"group#dfcd3542b1e4ff59ce641b3563397aee6f976628cbc54627c66c080a64be158e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dfcd3542b1e4ff59ce641b3563397aee6f976628cbc54627c66c080a64be158e","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns"]},
"group#42c106b67a5b9f045c32cdba71fe0271ce9899948b3f4e8cdcdcded8fd0d3b7b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42c106b67a5b9f045c32cdba71fe0271ce9899948b3f4e8cdcdcded8fd0d3b7b","st":[71,540,3],"unstructured":"yes","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/endpoint"]},
"group#16e279b589b6552dd87e8d3b7e863b9e10546a7087b4a0e042fc5f9ca1b7cb8f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16e279b589b6552dd87e8d3b7e863b9e10546a7087b4a0e042fc5f9ca1b7cb8f","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/present"]},
"group#97423a6579dfe63dc28df506e13e5a8413938021a64e76d45a2be7f901e486a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97423a6579dfe63dc28df506e13e5a8413938021a64e76d45a2be7f901e486a6","st":[76,690,3],"unstructured":"no","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
