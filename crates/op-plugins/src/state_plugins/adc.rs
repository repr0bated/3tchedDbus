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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","decisions":{"direct_pii":[940,2040],"linkable_pii":[940,2040],"secret":[970,2280]},"ip":[0,1000],"pii":[30,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"15923bd888014a15aa8fe5aa0d3f34c322e2892167e2de1ff1e94b371d1a6bf1","unstructured":"no"} */ /// Whether ADC is configured.
    #[schemars(
        description = "Whether ADC is configured",
        extend("x-oscal-subid" = "exp.software.plugin.adc.configured.render@v1")
    )]
    pub configured: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"secret":[960,2350]},"ip":[0,1000],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"75ba8fb6830f39b5040ec4beb9c6bbe2c91a6d181bcffb07fb8670680405923e","unstructured":"no"} */ /// Whether Google has validated the configured credential.
    pub authenticated: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"43d8151f033c44c46f3e4d0b1ddd734932e7007ccb94542c117ea99fc5ca2a0c","unstructured":"unresolved"} */ /// Current provider validation state.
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
"group#15923bd888014a15aa8fe5aa0d3f34c322e2892167e2de1ff1e94b371d1a6bf1":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","decisions":{"direct_pii":[940,2040],"linkable_pii":[940,2040],"secret":[970,2280]},"ip":[0,1000],"pii":[30,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"15923bd888014a15aa8fe5aa0d3f34c322e2892167e2de1ff1e94b371d1a6bf1","unstructured":"no","targets":["state#/fields/configured"]},
"group#75ba8fb6830f39b5040ec4beb9c6bbe2c91a6d181bcffb07fb8670680405923e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"secret":[960,2350]},"ip":[0,1000],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"75ba8fb6830f39b5040ec4beb9c6bbe2c91a6d181bcffb07fb8670680405923e","unstructured":"no","targets":["state#/fields/authenticated"]},
"group#43d8151f033c44c46f3e4d0b1ddd734932e7007ccb94542c117ea99fc5ca2a0c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"43d8151f033c44c46f3e4d0b1ddd734932e7007ccb94542c117ea99fc5ca2a0c","unstructured":"unresolved","targets":["state#/fields/validation"]},
"group#57643ab676e67f8d47296f758fc5812bdd409ec5f409107bf9467596915dba4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"identity_access","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57643ab676e67f8d47296f758fc5812bdd409ec5f409107bf9467596915dba4f","unstructured":"no","targets":["state#/fields/validation/field_type/one_of/0"]},
"group#543a072e788666761dec84e31e8c3e35247aa381fff1ec00f7a4ff359b320636":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"identity_access","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"543a072e788666761dec84e31e8c3e35247aa381fff1ec00f7a4ff359b320636","unstructured":"no","targets":["state#/fields/validation/field_type/one_of/1"]},
"group#f7167adb89e75c71362149b35f3fa4c1fda687547754e8ff1b7d33e7ce306d94":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"identity_access","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f7167adb89e75c71362149b35f3fa4c1fda687547754e8ff1b7d33e7ce306d94","unstructured":"no","targets":["method_input:get_status#/methods/get_status/args"]},
"group#b1c05fbba60b51ba7813f89106815b4a74507b7e45a2277f698f0b65b546da80":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b1c05fbba60b51ba7813f89106815b4a74507b7e45a2277f698f0b65b546da80","unstructured":"no","targets":["method_input:get_status#/methods/get_status/args/additionalProperties"]},
"group#98991552010fbbb0cfe9627d851c26c36345249a09ab7a4a3429d59967e04d98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"98991552010fbbb0cfe9627d851c26c36345249a09ab7a4a3429d59967e04d98","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns"]},
"group#8d04308aa85f8792a6350dd8b23b3ffa71fe7deb5fd9fa601f0a9b590dfb5e97":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d04308aa85f8792a6350dd8b23b3ffa71fe7deb5fd9fa601f0a9b590dfb5e97","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcFailureKind"]},
"group#68b3404c04c961123a15c509a1d02d1d108964e5a9cd57a430dd2db43028cd78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68b3404c04c961123a15c509a1d02d1d108964e5a9cd57a430dd2db43028cd78","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure"]},
"group#4cfdfa1cb77306f58223811125fb7536bb16591c759a914ece10b92c6668b7ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cfdfa1cb77306f58223811125fb7536bb16591c759a914ece10b92c6668b7ad","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/additionalProperties"]},
"group#88e623f06244bab8e9a5e91002dbf50053e1b5701133cec85e27d37d1fff34a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88e623f06244bab8e9a5e91002dbf50053e1b5701133cec85e27d37d1fff34a2","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/properties/kind"]},
"group#a2a456bfc4432db1d0d66dbb7973e3e2610d3681c327055a32911c01b252e0bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[20,980],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a2a456bfc4432db1d0d66dbb7973e3e2610d3681c327055a32911c01b252e0bd","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/properties/message"]},
"group#73be82f814e90c540bc5e9203ce3b809b0f8fbf8ca25fa9de1d30dd42a350f6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"identity_access","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73be82f814e90c540bc5e9203ce3b809b0f8fbf8ca25fa9de1d30dd42a350f6a","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/properties/retryable"]},
"group#1dc8d6fa0e16f33fc2237d40d98fee8f53a2de1c10b60c29b7b250ad1642db41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1dc8d6fa0e16f33fc2237d40d98fee8f53a2de1c10b60c29b7b250ad1642db41","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcValidationState"]},
"group#38688c08fe9d651f0db4e32b6725ce668d50a611b633dd72b1e1b1d5041cb998":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38688c08fe9d651f0db4e32b6725ce668d50a611b633dd72b1e1b1d5041cb998","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcValidationState/oneOf/0"]},
"group#6c44c287014fea7acd8219fe0819dbd1b1b05dbd0582cadd6c2d21946e9dd2e3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"identity_access","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c44c287014fea7acd8219fe0819dbd1b1b05dbd0582cadd6c2d21946e9dd2e3","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcValidationState/oneOf/1"]},
"group#6607e1aba7ff940566049f3a00603d79260304059b1cee1af0f20dad96b1dacd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6607e1aba7ff940566049f3a00603d79260304059b1cee1af0f20dad96b1dacd","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/additionalProperties"]},
"group#65017ba8b1c520d5e9a3950822e5576d09da3beb9a06f9012626fc31463bb3c0":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":1000,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"65017ba8b1c520d5e9a3950822e5576d09da3beb9a06f9012626fc31463bb3c0","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/authenticated"]},
"group#d0c6cd5175688e13197702774ab101d780a8d191f087ccdd204803fa05d51ae9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"secret":[980,2120]},"ip":[0,1000],"pii":[10,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"d0c6cd5175688e13197702774ab101d780a8d191f087ccdd204803fa05d51ae9","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/configured"]},
"group#63a09baf966980fdcd7347c28981dd6b1b1ad43c25f5abdb63fcff43df7eea7e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63a09baf966980fdcd7347c28981dd6b1b1ad43c25f5abdb63fcff43df7eea7e","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/failure"]},
"group#f874f00e0e49273e8852c8da8dd28e4d5f016d7ff5dcad81e8629520bfed0019":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f874f00e0e49273e8852c8da8dd28e4d5f016d7ff5dcad81e8629520bfed0019","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/failure/anyOf/0"]},
"group#e83d3dce4716c6cbff6ad7bc7a3abd0d20269a5cdddee9976bff4128b2c6786b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e83d3dce4716c6cbff6ad7bc7a3abd0d20269a5cdddee9976bff4128b2c6786b","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/failure/anyOf/1"]},
"group#d05005db8e2ffb1aa948762c9d5d2c79203ef1bb503bfe88b0f716fbf90202ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d05005db8e2ffb1aa948762c9d5d2c79203ef1bb503bfe88b0f716fbf90202ca","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/provider"]},
"group#e2b88634b899cab9ede5f1341f2c07f5ab8a05cc1eb13945779d26ccbca00c58":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2b88634b899cab9ede5f1341f2c07f5ab8a05cc1eb13945779d26ccbca00c58","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/validation"]}
}"####,
    }
}
// End source-owned Jev field context.
