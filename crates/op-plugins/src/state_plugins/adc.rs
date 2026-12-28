use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::prelude::*;

const ADC_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// ADC plugin state schema.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.adc.schema@v2"))]
#[schemars(extend("x-oscal-category" = "software"))]
pub struct AdcState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","decisions":{"direct_pii":[940,2040],"linkable_pii":[940,2040],"secret":[970,2280]},"ip":[0,1000],"pii":[30,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"b9e0541ed4ee76b1b1332e01a70bb6f87490ed73a79fba7b1cfd0afdda35c04c","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether ADC is configured.
    #[schemars(
        description = "Whether ADC is configured",
        extend("x-oscal-subid" = "exp.software.plugin.adc.configured.render@v1")
    )]
    pub configured: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"secret":[960,2350]},"ip":[0,1000],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"bf005878b395b60cb7d4d2ae2a6136ef7adc3330151507dff274734afbfb39cf","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether Google has validated the configured credential.
    pub authenticated: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"da166e76874762b126db2475434940a6620e68b78a73b4fc3a79cb0dc182c6d9","st":[64,920,3],"unstructured":"unresolved","semantic_type_hint":"status"} */ /// Current provider validation state.
    pub validation: super::gcloud_adc::AdcValidationState,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetStatusInput {}

pub struct AdcPlugin;

impl Default for AdcPlugin {
    fn default() -> Self {
        Self
    }
}

impl AdcPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for AdcPlugin {
    fn name(&self) -> &str {
        "adc"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(adc_schema().subsidiary(|capability| capability == "adc.read"))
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

/// Canonical `adc` schema, derived from the structs via schemars.
pub fn adc_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(AdcState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "adc",
        "2.0.0",
        "Application default credentials provider validation state",
        &root,
    );

    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    schema.methods.insert(
        "get_status".to_string(),
        method_decl_from_schemars_with_output::<GetStatusInput, super::gcloud_adc::AdcAuthStatus>(
            "get_status",
            SideEffect::Read,
            true,
            "adc.read",
            "obs.software.plugin.adc.status.get@v2",
        ),
    );

    schema.capabilities.insert(
        "adc.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "adc.read".to_string(),
            description: "Grants: get_status.".to_string(),
        },
    );

    schema
}

pub(crate) async fn dispatch_adc_with_provider(
    provider: &dyn super::gcloud_adc::AdcStatusProvider,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    dispatch_adc_with_provider_timeout(provider, method, args, ADC_PROBE_TIMEOUT).await
}

async fn dispatch_adc_with_provider_timeout(
    provider: &dyn super::gcloud_adc::AdcStatusProvider,
    method: &str,
    args: &serde_json::Value,
    timeout: std::time::Duration,
) -> Result<serde_json::Value> {
    match method {
        "get_status" => {
            serde_json::from_value::<GetStatusInput>(args.clone())?;
            let status = match tokio::time::timeout(timeout, provider.check_auth_status()).await {
                Ok(result) => result?,
                Err(_) => super::gcloud_adc::provider_timeout_status(),
            };
            Ok(serde_json::to_value(status)?)
        }
        other => Err(anyhow::anyhow!("unknown adc method: {other}")),
    }
}

/// Compatibility ADC surface backed by the same official Google provider as
/// `gcloud_adc`; credential material remains inside that adapter.
pub async fn dispatch_adc_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    dispatch_adc_with_provider(&super::gcloud_adc::GoogleCloudAuthProvider, method, args).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;

    struct FakeProvider(std::result::Result<super::super::gcloud_adc::AdcAuthStatus, &'static str>);

    #[async_trait]
    impl super::super::gcloud_adc::AdcStatusProvider for FakeProvider {
        async fn check_auth_status(&self) -> Result<super::super::gcloud_adc::AdcAuthStatus> {
            self.0.clone().map_err(anyhow::Error::msg)
        }
    }

    fn validated() -> super::super::gcloud_adc::AdcAuthStatus {
        super::super::gcloud_adc::AdcAuthStatus {
            provider: "google_application_default_credentials".to_string(),
            configured: true,
            authenticated: true,
            validation: super::super::gcloud_adc::AdcValidationState::Validated,
            failure: None,
        }
    }

    #[tokio::test]
    async fn compatibility_surface_returns_the_provider_validated_contract() {
        let value = dispatch_adc_with_provider(
            &FakeProvider(Ok(validated())),
            "get_status",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert_eq!(value["configured"], true);
        assert_eq!(value["authenticated"], true);
        assert_eq!(value["validation"], "validated");
    }

    #[tokio::test]
    async fn compatibility_surface_rejects_input_and_propagates_provider_errors() {
        let provider = FakeProvider(Err("provider adapter failed"));
        let error = dispatch_adc_with_provider(
            &provider,
            "get_status",
            &serde_json::json!({"unexpected": true}),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("unknown field"));

        let error = dispatch_adc_with_provider(&provider, "get_status", &serde_json::json!({}))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "provider adapter failed");
    }

    struct PendingProvider;

    #[async_trait]
    impl super::super::gcloud_adc::AdcStatusProvider for PendingProvider {
        async fn check_auth_status(&self) -> Result<super::super::gcloud_adc::AdcAuthStatus> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn compatibility_surface_has_a_bounded_provider_deadline() {
        let value = dispatch_adc_with_provider_timeout(
            &PendingProvider,
            "get_status",
            &serde_json::json!({}),
            std::time::Duration::from_millis(1),
        )
        .await
        .unwrap();
        assert_eq!(value["validation"], "provider_unavailable");
        assert_eq!(value["authenticated"], false);
    }

    #[test]
    fn method_schema_has_typed_input_and_output() {
        let method = &adc_schema().methods["get_status"];
        assert_eq!(method.args["type"], "object");
        assert_eq!(method.returns.as_ref().unwrap()["type"], "object");
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(AdcState)).unwrap();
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
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("adc", |_ctx| std::sync::Arc::new(AdcPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "adc",
        contract_sha256: "c9d67bca09d093a2001fcd6e6fc32e0968f9b5940c656c1838fe7f7d3cdc00a1",
        annotations_json: r####"{
"group#b9e0541ed4ee76b1b1332e01a70bb6f87490ed73a79fba7b1cfd0afdda35c04c":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","decisions":{"direct_pii":[940,2040],"linkable_pii":[940,2040],"secret":[970,2280]},"ip":[0,1000],"pii":[30,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"b9e0541ed4ee76b1b1332e01a70bb6f87490ed73a79fba7b1cfd0afdda35c04c","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/configured"]},
"group#bf005878b395b60cb7d4d2ae2a6136ef7adc3330151507dff274734afbfb39cf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"secret":[960,2350]},"ip":[0,1000],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"bf005878b395b60cb7d4d2ae2a6136ef7adc3330151507dff274734afbfb39cf","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/authenticated"]},
"group#da166e76874762b126db2475434940a6620e68b78a73b4fc3a79cb0dc182c6d9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"da166e76874762b126db2475434940a6620e68b78a73b4fc3a79cb0dc182c6d9","st":[64,920,3],"unstructured":"unresolved","targets":["state#/fields/validation"]},
"group#7464f284e5779a1d991c67e3dc1aefad1c2825aadcb80bc48b7e9bf76b25a5d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"identity_access","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7464f284e5779a1d991c67e3dc1aefad1c2825aadcb80bc48b7e9bf76b25a5d0","st":[58,730,3],"unstructured":"no","targets":["state#/fields/validation/field_type/one_of/0"]},
"group#009311f2d8869ca783137271d10cc61fd4294793ddbdb758b2205e62d6011da5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"identity_access","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"009311f2d8869ca783137271d10cc61fd4294793ddbdb758b2205e62d6011da5","st":[58,720,3],"unstructured":"no","targets":["state#/fields/validation/field_type/one_of/1"]},
"group#646f339989e07bb3534935d4d1f3f4499c56aa5e746834d946c4189453226c60":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"identity_access","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"646f339989e07bb3534935d4d1f3f4499c56aa5e746834d946c4189453226c60","st":[65,1000,2],"unstructured":"no","targets":["method_input:get_status#/methods/get_status/args"]},
"group#2d43eff0f944565c2f0f8c47589b78841d78ce7ca29fdf2662eaee898a2c0999":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d43eff0f944565c2f0f8c47589b78841d78ce7ca29fdf2662eaee898a2c0999","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_status#/methods/get_status/args/additionalProperties"]},
"group#50191adbfb8bbab931898f8dd38336b31046446f2e95c8980031859eff4be834":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"50191adbfb8bbab931898f8dd38336b31046446f2e95c8980031859eff4be834","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns"]},
"group#bbf9f12c4337527fcb8d9efdac0309fafc83090879a3adc24264d69b42772e28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbf9f12c4337527fcb8d9efdac0309fafc83090879a3adc24264d69b42772e28","st":[19,780,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcFailureKind"]},
"group#c14882d6068093820759c6d0809dfb8356a8f172dda8ebe7add565de5ef85644":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c14882d6068093820759c6d0809dfb8356a8f172dda8ebe7add565de5ef85644","st":[65,860,3],"unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure"]},
"group#2320dd3f2b38d14dc9655c7633981c3cd033e10bd1c654d58e853ea15dc6524d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2320dd3f2b38d14dc9655c7633981c3cd033e10bd1c654d58e853ea15dc6524d","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/additionalProperties"]},
"group#622d507130da94d4512561bedbe08ec0b76f32099d0a2c249772cdaeba6c5d23":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"622d507130da94d4512561bedbe08ec0b76f32099d0a2c249772cdaeba6c5d23","st":[19,880,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/properties/kind"]},
"group#026eaca3556b9640ec1677008c5e54996f02ae978da93f695243a87be8fc5bf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[20,980],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"026eaca3556b9640ec1677008c5e54996f02ae978da93f695243a87be8fc5bf9","st":[20,940,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/properties/message"]},
"group#f890869f5e69f512d620d9ab4471fd3ad6a3cccb484785c80be1214acedc5f7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"identity_access","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f890869f5e69f512d620d9ab4471fd3ad6a3cccb484785c80be1214acedc5f7a","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/properties/retryable"]},
"group#314f4b9d6a6a4cc0dd2360f31e545b45dd6af625844dfa4038b6c757e245b62a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"314f4b9d6a6a4cc0dd2360f31e545b45dd6af625844dfa4038b6c757e245b62a","st":[58,680,3],"unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcValidationState"]},
"group#e1be77b14474c72ffe7a746b451aae268593c0564602146691b475c67e1f71d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1be77b14474c72ffe7a746b451aae268593c0564602146691b475c67e1f71d8","st":[58,1000,2],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcValidationState/oneOf/0"]},
"group#d3af6ef5c362371359eab7b9bc0e231f98e99eec390a38b3d35a59bc979ac36c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"identity_access","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3af6ef5c362371359eab7b9bc0e231f98e99eec390a38b3d35a59bc979ac36c","st":[58,1000,2],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcValidationState/oneOf/1"]},
"group#fd5ed679cb193192b86cb69f1114127d1f7d8b81edc3239bfc47a07dec1eb81b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fd5ed679cb193192b86cb69f1114127d1f7d8b81edc3239bfc47a07dec1eb81b","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/additionalProperties"]},
"group#0d1cd335bd3ae3a5854ffb3fe975313b4ac8b3cdfe72ba821ddd5efd5e4ddb80":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0d1cd335bd3ae3a5854ffb3fe975313b4ac8b3cdfe72ba821ddd5efd5e4ddb80","st":[1,990,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/authenticated"]},
"group#a7f02b4a56e3557598e0007ab6a9c20bbf0ceb02b58f1ed1b5503f603213d253":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"secret":[980,2120]},"ip":[0,1000],"pii":[10,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"a7f02b4a56e3557598e0007ab6a9c20bbf0ceb02b58f1ed1b5503f603213d253","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/configured"]},
"group#414db34b525c93c136edb9889600f5932158640576f24865baa0f7d9a4d76b44":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"414db34b525c93c136edb9889600f5932158640576f24865baa0f7d9a4d76b44","st":[65,840,3],"unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/failure"]},
"group#c3de318e92b5f103b110c11bd622e019140c56639f4be7a348986cd110fa32d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3de318e92b5f103b110c11bd622e019140c56639f4be7a348986cd110fa32d0","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/failure/anyOf/0"]},
"group#3e9636ad8424572e483ac847fb05c8bfddd184b680f48a4f47d984c1fb7215b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e9636ad8424572e483ac847fb05c8bfddd184b680f48a4f47d984c1fb7215b6","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/failure/anyOf/1"]},
"group#eedce79695fa4ce416208b7cabbf059c0f771d588d7fe804cff9068085637ec3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eedce79695fa4ce416208b7cabbf059c0f771d588d7fe804cff9068085637ec3","st":[66,350,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/provider"]},
"group#46fb6a27b2ac7e526951650f61e133a22b1877cd3385cd7cd8dd3bf5b5f866cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46fb6a27b2ac7e526951650f61e133a22b1877cd3385cd7cd8dd3bf5b5f866cd","st":[59,710,3],"unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/validation"]}
}"####,
    }
}
// End source-owned Jev field context.
