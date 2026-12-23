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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a12c2cc736f9fa8e33014cc223ec4926419edb554adafc285fee75fcd89d7f0","unstructured":"no"} */ /// Whether ADC is configured.
    #[schemars(
        description = "Whether ADC is configured",
        extend("x-oscal-subid" = "exp.software.plugin.adc.configured.render@v1")
    )]
    pub configured: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f23d409ef46b95e986e9cf9f55d2e4b450d582496b8d5a6da3dad90109075b64","unstructured":"no"} */ /// Whether Google has validated the configured credential.
    pub authenticated: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"643544fb313c775c6a199d4d015430309d115a1f778bd788f51fddc5d442da9b","unstructured":"unresolved"} */ /// Current provider validation state.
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
"group#9a12c2cc736f9fa8e33014cc223ec4926419edb554adafc285fee75fcd89d7f0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a12c2cc736f9fa8e33014cc223ec4926419edb554adafc285fee75fcd89d7f0","unstructured":"no","targets":["state#/fields/configured"]},
"group#f23d409ef46b95e986e9cf9f55d2e4b450d582496b8d5a6da3dad90109075b64":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f23d409ef46b95e986e9cf9f55d2e4b450d582496b8d5a6da3dad90109075b64","unstructured":"no","targets":["state#/fields/authenticated"]},
"group#643544fb313c775c6a199d4d015430309d115a1f778bd788f51fddc5d442da9b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"643544fb313c775c6a199d4d015430309d115a1f778bd788f51fddc5d442da9b","unstructured":"unresolved","targets":["state#/fields/validation"]},
"group#fce9b6a97f82979a03bb40f923f850a4bdfcd110e29f376dec8410c2ee51cf40":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fce9b6a97f82979a03bb40f923f850a4bdfcd110e29f376dec8410c2ee51cf40","unstructured":"no","targets":["state#/fields/validation/field_type/one_of/0"]},
"group#c3da7bd3f6a3da0f4e2ab2a87939c9e3f6623cd7b34298ed18968977232e6af0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3da7bd3f6a3da0f4e2ab2a87939c9e3f6623cd7b34298ed18968977232e6af0","unstructured":"no","targets":["state#/fields/validation/field_type/one_of/1"]},
"group#7de45381f41057a7f9285d0a6b09a9572a25fe4cf3f05343e3104496b8629e6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7de45381f41057a7f9285d0a6b09a9572a25fe4cf3f05343e3104496b8629e6e","unstructured":"no","targets":["method_input:get_status#/methods/get_status/args"]},
"group#b5347306fd6327065e05c7b00f7018380a8b3326a76a9d8d08c0794e201ffa83":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b5347306fd6327065e05c7b00f7018380a8b3326a76a9d8d08c0794e201ffa83","unstructured":"no","targets":["method_input:get_status#/methods/get_status/args/additionalProperties"]},
"group#d3b3b6e2abe39a3378f6f3da044247edf2461e4896af0f5c05414e20cae3be56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d3b3b6e2abe39a3378f6f3da044247edf2461e4896af0f5c05414e20cae3be56","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns"]},
"group#5ffe58bc58a000192b208403f246172e91dfa9722dc79a6507223249e8637e6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ffe58bc58a000192b208403f246172e91dfa9722dc79a6507223249e8637e6d","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcFailureKind"]},
"group#c197f3439d14b72c6ddadd8ad2562ab5594a7ac145de7603383d805daad2cda4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c197f3439d14b72c6ddadd8ad2562ab5594a7ac145de7603383d805daad2cda4","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure"]},
"group#55970b0f1986f91ce371a66b85623c586ce8e03d16d6e5c8b0d033eb3ce28cc6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55970b0f1986f91ce371a66b85623c586ce8e03d16d6e5c8b0d033eb3ce28cc6","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/additionalProperties"]},
"group#80237576bd772f0f7a0229d796aa117a7d7f2ff6b304bcdd48143999545cf1f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80237576bd772f0f7a0229d796aa117a7d7f2ff6b304bcdd48143999545cf1f5","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/properties/kind"]},
"group#cc15bd1bec3b6940c75ec301acd87722d9c6961d602b5e9c677be522345381ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"cc15bd1bec3b6940c75ec301acd87722d9c6961d602b5e9c677be522345381ce","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/properties/message"]},
"group#72e4a140b26c345d663911afc923416cf9878b5b9120a219628cef9bb57c63ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72e4a140b26c345d663911afc923416cf9878b5b9120a219628cef9bb57c63ab","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcProbeFailure/properties/retryable"]},
"group#ab96798807b9da4f2c29ef0f2280ff21aab779549ea3890383fdb8906f1842a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab96798807b9da4f2c29ef0f2280ff21aab779549ea3890383fdb8906f1842a9","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcValidationState"]},
"group#bd4dff877c639b1ec680ab108f5379ebe04d21fd248256a4417feec5afc7e57e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd4dff877c639b1ec680ab108f5379ebe04d21fd248256a4417feec5afc7e57e","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcValidationState/oneOf/0"]},
"group#4e34e13ee569cded4c16e78004768dafcb70c12ec58b5bb45a02759b0a53b6b8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e34e13ee569cded4c16e78004768dafcb70c12ec58b5bb45a02759b0a53b6b8","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/$defs/AdcValidationState/oneOf/1"]},
"group#1da640c1c95bdb711d6be8ab83588d6c327f48ecd415862a4c41823082729c98":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1da640c1c95bdb711d6be8ab83588d6c327f48ecd415862a4c41823082729c98","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/additionalProperties"]},
"group#a42e335b44877406b139202fd9dbe7d433f2b6acf9f5f5f1219eba83521c29fc":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a42e335b44877406b139202fd9dbe7d433f2b6acf9f5f5f1219eba83521c29fc","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/authenticated"]},
"group#187ed9e5c550e489c3b13d0f392f7fcd9f38493e5778fd262b74975658da877c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"187ed9e5c550e489c3b13d0f392f7fcd9f38493e5778fd262b74975658da877c","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/configured"]},
"group#3162d878de03113c584d0745c20ee4b094b30a8689c8082c29b860e0c4f4688c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3162d878de03113c584d0745c20ee4b094b30a8689c8082c29b860e0c4f4688c","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/failure"]},
"group#539e56c1ffa373f8842efb57efbd29e0e35e5e6a3f02d60d62a09a31e455d005":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"539e56c1ffa373f8842efb57efbd29e0e35e5e6a3f02d60d62a09a31e455d005","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/failure/anyOf/0"]},
"group#dbeeb06e59bca7e348982b48492286cd66e8e13864a27bac8cbace9a87ca79e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbeeb06e59bca7e348982b48492286cd66e8e13864a27bac8cbace9a87ca79e7","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/failure/anyOf/1"]},
"group#723017be9e931543c12fde01ec1d1426f3e61d0476adcc4eda5bb798a4bcea27":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"723017be9e931543c12fde01ec1d1426f3e61d0476adcc4eda5bb798a4bcea27","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/provider"]},
"group#c2fcb8876cd73ba62b9fe9a941d2d31829a7e9ebf43b76b9957dd42aee4b1749":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2fcb8876cd73ba62b9fe9a941d2d31829a7e9ebf43b76b9957dd42aee4b1749","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/validation"]}
}"####,
    }
}
// End source-owned Jev field context.
