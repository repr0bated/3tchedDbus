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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fddb304af0a43ee9763a9cc67298738a4e8277a2e80196df5447c74e44b70200","unstructured":"yes"} */ /// Declared endpoints.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6de538175b7d2dde9058e075af7cb0fef03f6e80f54fa937bf378f359f85b664","unstructured":"yes"} */ /// Exact endpoint declaration to look up, add or remove. Registration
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
"group#fddb304af0a43ee9763a9cc67298738a4e8277a2e80196df5447c74e44b70200":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fddb304af0a43ee9763a9cc67298738a4e8277a2e80196df5447c74e44b70200","unstructured":"yes","targets":["state#/fields/endpoints"]},
"group#6de538175b7d2dde9058e075af7cb0fef03f6e80f54fa937bf378f359f85b664":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6de538175b7d2dde9058e075af7cb0fef03f6e80f54fa937bf378f359f85b664","unstructured":"yes","targets":["method_input:add_endpoint#/methods/add_endpoint/args/properties/endpoint","method_input:get_endpoint#/methods/get_endpoint/args/properties/endpoint","method_input:remove_endpoint#/methods/remove_endpoint/args/properties/endpoint"]},
"group#38f99a57f487817e2db589e86c5b5e84f814f7b680b9b7c4980d6b84af191699":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38f99a57f487817e2db589e86c5b5e84f814f7b680b9b7c4980d6b84af191699","unstructured":"yes","targets":["state#/fields/endpoints/field_type/array"]},
"group#fea3e289d944e6b961b87cce36791752f965595be6f53a97fcf62f1d670cb355":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fea3e289d944e6b961b87cce36791752f965595be6f53a97fcf62f1d670cb355","unstructured":"yes","targets":["method_input:add_endpoint#/methods/add_endpoint/args"]},
"group#a0ea6c899f781570191c44eeeb88d47584c7220bcff8de302591327d561678ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0ea6c899f781570191c44eeeb88d47584c7220bcff8de302591327d561678ca","unstructured":"no","targets":["method_input:add_endpoint#/methods/add_endpoint/args/additionalProperties"]},
"group#8b209e2a530aecb54263727ac76f7de2bc0ec2f55e70c66df9cf82d0cf9fdcf4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8b209e2a530aecb54263727ac76f7de2bc0ec2f55e70c66df9cf82d0cf9fdcf4","unstructured":"yes","targets":["method_result:add_endpoint#/methods/add_endpoint/returns"]},
"group#a38c666263204285e8406fb0d658b22751dabc972d60be1c7c7db055fedce264":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a38c666263204285e8406fb0d658b22751dabc972d60be1c7c7db055fedce264","unstructured":"yes","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/endpoint"]},
"group#1c1589884ee35e843240c1a37efb81aff9697c8258b31683642278a2c3143e03":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1c1589884ee35e843240c1a37efb81aff9697c8258b31683642278a2c3143e03","unstructured":"no","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/present"]},
"group#77b45e3e96e03b1f41e4804f1dc1954f152a5a6406d80677f92eb3b721fee3d9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77b45e3e96e03b1f41e4804f1dc1954f152a5a6406d80677f92eb3b721fee3d9","unstructured":"no","targets":["method_result:add_endpoint#/methods/add_endpoint/returns/properties/revision"]},
"group#f0494aa2ec5f7d89c53df9f76e03678eb10c685e5e228ddf9edd190ba709d7e0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f0494aa2ec5f7d89c53df9f76e03678eb10c685e5e228ddf9edd190ba709d7e0","unstructured":"yes","targets":["method_input:get_endpoint#/methods/get_endpoint/args"]},
"group#f0e2234a79a0db5bcb15c943243dc71e41f1df84d85a220879b8979317271ed6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0e2234a79a0db5bcb15c943243dc71e41f1df84d85a220879b8979317271ed6","unstructured":"no","targets":["method_input:get_endpoint#/methods/get_endpoint/args/additionalProperties"]},
"group#3fc900b55a35dba175bb1f5a568551d8e3574905b9af1cb6660e8375e4db1c57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3fc900b55a35dba175bb1f5a568551d8e3574905b9af1cb6660e8375e4db1c57","unstructured":"yes","targets":["method_result:get_endpoint#/methods/get_endpoint/returns"]},
"group#bf9aa3d643f11cf3277e63c6699a3dcef8ddfbc6d72c61f192887994c1317772":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf9aa3d643f11cf3277e63c6699a3dcef8ddfbc6d72c61f192887994c1317772","unstructured":"yes","targets":["method_result:get_endpoint#/methods/get_endpoint/returns/properties/endpoint"]},
"group#605ccaa00c8316e1e8c147a6622dd963e2638f7c7e90dd87c66b9fd1e22381d1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"605ccaa00c8316e1e8c147a6622dd963e2638f7c7e90dd87c66b9fd1e22381d1","unstructured":"no","targets":["method_input:list_endpoints#/methods/list_endpoints/args"]},
"group#a7bca4b0be89d144cfc805c32b9dd98027e91ad7f220f0036afe6cc320e55bf4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a7bca4b0be89d144cfc805c32b9dd98027e91ad7f220f0036afe6cc320e55bf4","unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns"]},
"group#3331f0e27dc6a9bd9baa8d8718ea899f6c4f655e55a5c31f61f3358669284a6a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3331f0e27dc6a9bd9baa8d8718ea899f6c4f655e55a5c31f61f3358669284a6a","unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns/properties/endpoints"]},
"group#b41379aa1db995162e8f323f6a57fc4291e86c108e2e3517454295daf7579230":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b41379aa1db995162e8f323f6a57fc4291e86c108e2e3517454295daf7579230","unstructured":"yes","targets":["method_result:list_endpoints#/methods/list_endpoints/returns/properties/endpoints/items"]},
"group#3820bfdd5ac57fc460d67fdd8839917736c8c16ff4f3e598c3372071aeec819b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3820bfdd5ac57fc460d67fdd8839917736c8c16ff4f3e598c3372071aeec819b","unstructured":"yes","targets":["method_input:remove_endpoint#/methods/remove_endpoint/args"]},
"group#87a702edccd91064e9b58969f6946b1d5b8d256c39a9b474c422666dbb934a6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87a702edccd91064e9b58969f6946b1d5b8d256c39a9b474c422666dbb934a6a","unstructured":"no","targets":["method_input:remove_endpoint#/methods/remove_endpoint/args/additionalProperties"]},
"group#61bed0578c1c4c88733796e358c2b8a9f090e713f20dc0382bf75a03c37d0ba1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61bed0578c1c4c88733796e358c2b8a9f090e713f20dc0382bf75a03c37d0ba1","unstructured":"unresolved","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns"]},
"group#10ed79ed8a85f13c53b4a43cb21fd5cd12e128e0b2a1542806a5246c5619fa82":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10ed79ed8a85f13c53b4a43cb21fd5cd12e128e0b2a1542806a5246c5619fa82","unstructured":"yes","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/endpoint"]},
"group#525621a70cdef2febe3cb7f5089d06d35037ba973b4989dd6f91aec51c0a04a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"525621a70cdef2febe3cb7f5089d06d35037ba973b4989dd6f91aec51c0a04a9","unstructured":"no","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/present"]},
"group#1158d8e3463c663ed994bc664cc6885d9054936fae9f20389a31c78b7c1dcfeb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1158d8e3463c663ed994bc664cc6885d9054936fae9f20389a31c78b7c1dcfeb","unstructured":"no","targets":["method_result:remove_endpoint#/methods/remove_endpoint/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
