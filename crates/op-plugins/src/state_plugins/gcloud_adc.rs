use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::prelude::*;

const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const ADC_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdcValidationState {
    /// The SDK could not construct a usable ADC credential configuration.
    NotConfigured,
    ConfiguredUnverified,
    ProviderUnavailable,
    Rejected,
    Validated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdcFailureKind {
    Configuration,
    ProviderUnavailable,
    ProviderRejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdcProbeFailure {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3362d5c8420ac3a49ce24dfa5a39329c6ae2f91a4e03fe574bcb23d9bf38bac0","st":[19,720,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ pub kind: AdcFailureKind,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01320d3fe222bcb745e0536fa153056831b03721ec65803d9d87b73f16f0b427","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub retryable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[20,980],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"4720dc08f59a7842427e8ccaae35642ae334d02c9e0bc0199a18b5751fdbf8b0","st":[20,990,3],"unstructured":"yes","semantic_type_hint":"error_message"} */ pub message: String,
}

/// Provider-backed ADC status. Tokens and credential fields are intentionally
/// absent from this public contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdcAuthStatus {
    pub provider: String,
    pub configured: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e12da1bafeba47c162aa2cd791b9ec574188f95dbac1acd515e1c1355563569d","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True only after Google issued an access token.
    pub authenticated: bool,
    pub validation: AdcValidationState,
    pub failure: Option<AdcProbeFailure>,
}

impl AdcAuthStatus {
    fn not_configured(failure: AdcProbeFailure) -> Self {
        Self {
            provider: "google_application_default_credentials".to_string(),
            configured: false,
            authenticated: false,
            validation: AdcValidationState::NotConfigured,
            failure: Some(failure),
        }
    }

    fn validation_failed(state: AdcValidationState, failure: AdcProbeFailure) -> Self {
        Self {
            provider: "google_application_default_credentials".to_string(),
            configured: true,
            authenticated: false,
            validation: state,
            failure: Some(failure),
        }
    }

    fn validated() -> Self {
        Self {
            provider: "google_application_default_credentials".to_string(),
            configured: true,
            authenticated: true,
            validation: AdcValidationState::Validated,
            failure: None,
        }
    }
}

pub(crate) fn provider_timeout_status() -> AdcAuthStatus {
    AdcAuthStatus::validation_failed(
        AdcValidationState::ProviderUnavailable,
        AdcProbeFailure {
            kind: AdcFailureKind::ProviderUnavailable,
            retryable: true,
            message: "Google credential validation timed out".to_string(),
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.gcloud-adc.schema@v2"))]
#[schemars(extend("x-oscal-category" = "software"))]
pub struct GcloudAdcState {
    pub status: AdcAuthStatus,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckAuthStatusInput {}

#[async_trait]
pub(crate) trait AdcStatusProvider: Send + Sync {
    async fn check_auth_status(&self) -> Result<AdcAuthStatus>;
}

pub(crate) struct GoogleCloudAuthProvider;

#[async_trait]
impl AdcStatusProvider for GoogleCloudAuthProvider {
    async fn check_auth_status(&self) -> Result<AdcAuthStatus> {
        use google_cloud_auth::credentials::Builder;

        // The official SDK owns ADC file and metadata-service discovery.
        let credentials = match Builder::default()
            .with_scopes([CLOUD_PLATFORM_SCOPE])
            .build_access_token_credentials()
        {
            Ok(credentials) => credentials,
            Err(error) => {
                let message = if error.is_loading() {
                    "ADC credentials could not be loaded"
                } else if error.is_parsing() {
                    "ADC credentials could not be parsed"
                } else if error.is_unknown_type() {
                    "ADC credential type is unknown"
                } else if error.is_missing_field() {
                    "ADC credentials are missing a required field"
                } else if error.is_not_supported() {
                    "ADC credential type is unsupported"
                } else {
                    "ADC credentials could not be configured"
                };
                return Ok(AdcAuthStatus::not_configured(AdcProbeFailure {
                    kind: AdcFailureKind::Configuration,
                    retryable: false,
                    message: message.to_string(),
                }));
            }
        };

        match credentials.access_token().await {
            Ok(token) if !token.token.is_empty() => {
                drop(token);
                Ok(AdcAuthStatus::validated())
            }
            Ok(token) => {
                drop(token);
                Ok(AdcAuthStatus::validation_failed(
                    AdcValidationState::Rejected,
                    AdcProbeFailure {
                        kind: AdcFailureKind::ProviderRejected,
                        retryable: false,
                        message: "Google returned an unusable credential response".to_string(),
                    },
                ))
            }
            Err(error) => {
                let retryable = error.is_transient();
                let (kind, message) = if retryable {
                    (
                        AdcFailureKind::ProviderUnavailable,
                        "Google credential validation is temporarily unavailable",
                    )
                } else {
                    (
                        AdcFailureKind::ProviderRejected,
                        "Google did not validate the configured ADC credential",
                    )
                };
                // SDK errors may contain response bodies. Never format them.
                drop(error);
                let state = if retryable {
                    AdcValidationState::ProviderUnavailable
                } else {
                    AdcValidationState::Rejected
                };
                Ok(AdcAuthStatus::validation_failed(
                    state,
                    AdcProbeFailure {
                        kind,
                        retryable,
                        message: message.to_string(),
                    },
                ))
            }
        }
    }
}

pub struct GcloudAdcPlugin;

impl Default for GcloudAdcPlugin {
    fn default() -> Self {
        Self
    }
}

impl GcloudAdcPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for GcloudAdcPlugin {
    fn name(&self) -> &str {
        "gcloud_adc"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(gcloud_adc_schema().subsidiary(|capability| matches!(capability, "gcloud_adc.read")))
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

pub fn gcloud_adc_schema() -> PluginSchema {
    let root =
        serde_json::to_value(schemars::schema_for!(GcloudAdcState)).expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "gcloud_adc",
        "2.0.0",
        "Google Cloud ADC provider validation state",
        &root,
    );
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;
    schema.methods.insert(
        "check_auth_status".to_string(),
        method_decl_from_schemars_with_output::<CheckAuthStatusInput, AdcAuthStatus>(
            "check_auth_status",
            SideEffect::Read,
            true,
            "gcloud_adc.read",
            "obs.software.plugin.gcloud-adc.auth-status.check@v2",
        ),
    );
    schema.capabilities.insert(
        "gcloud_adc.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "gcloud_adc.read".to_string(),
            description: "Grants: check_auth_status.".to_string(),
        },
    );
    schema
}

pub(crate) async fn dispatch_gcloud_adc_with_provider(
    provider: &dyn AdcStatusProvider,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    dispatch_gcloud_adc_with_provider_timeout(provider, method, args, ADC_PROBE_TIMEOUT).await
}

async fn dispatch_gcloud_adc_with_provider_timeout(
    provider: &dyn AdcStatusProvider,
    method: &str,
    args: &serde_json::Value,
    timeout: std::time::Duration,
) -> Result<serde_json::Value> {
    match method {
        "check_auth_status" => {
            serde_json::from_value::<CheckAuthStatusInput>(args.clone())?;
            let status = match tokio::time::timeout(timeout, provider.check_auth_status()).await {
                Ok(result) => result?,
                Err(_) => provider_timeout_status(),
            };
            Ok(serde_json::to_value(status)?)
        }
        other => Err(anyhow::anyhow!("unknown gcloud_adc method: {other}")),
    }
}

pub async fn dispatch_gcloud_adc_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    dispatch_gcloud_adc_with_provider(&GoogleCloudAuthProvider, method, args).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;

    struct FakeProvider(std::result::Result<AdcAuthStatus, &'static str>);
    #[async_trait]
    impl AdcStatusProvider for FakeProvider {
        async fn check_auth_status(&self) -> Result<AdcAuthStatus> {
            self.0.clone().map_err(anyhow::Error::msg)
        }
    }

    fn failure_status(kind: AdcFailureKind, retryable: bool) -> AdcAuthStatus {
        let failure = AdcProbeFailure {
            kind,
            retryable,
            message: "sanitized".to_string(),
        };
        if kind == AdcFailureKind::Configuration {
            AdcAuthStatus::not_configured(failure)
        } else {
            let state = if retryable {
                AdcValidationState::ProviderUnavailable
            } else {
                AdcValidationState::Rejected
            };
            AdcAuthStatus::validation_failed(state, failure)
        }
    }

    #[tokio::test]
    async fn validated_status_contains_no_credential_fields() {
        let value = dispatch_gcloud_adc_with_provider(
            &FakeProvider(Ok(AdcAuthStatus::validated())),
            "check_auth_status",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert_eq!(value["authenticated"], true);
        assert_eq!(value["validation"], "validated");
        let encoded = serde_json::to_string(&value).unwrap();
        for name in [
            "access_token",
            "refresh_token",
            "private_key",
            "client_secret",
        ] {
            assert!(!encoded.contains(name));
        }
    }

    #[tokio::test]
    async fn failure_classes_remain_distinct_and_unprobed() {
        for (kind, retryable) in [
            (AdcFailureKind::Configuration, false),
            (AdcFailureKind::ProviderUnavailable, true),
            (AdcFailureKind::ProviderRejected, false),
        ] {
            let value = dispatch_gcloud_adc_with_provider(
                &FakeProvider(Ok(failure_status(kind, retryable))),
                "check_auth_status",
                &serde_json::json!({}),
            )
            .await
            .unwrap();
            assert_eq!(value["authenticated"], false);
            let expected_validation = match kind {
                AdcFailureKind::Configuration => "not_configured",
                AdcFailureKind::ProviderUnavailable => "provider_unavailable",
                AdcFailureKind::ProviderRejected => "rejected",
            };
            assert_eq!(value["validation"], expected_validation);
            assert_eq!(value["failure"]["retryable"], retryable);
            assert_eq!(
                serde_json::from_value::<AdcFailureKind>(value["failure"]["kind"].clone()).unwrap(),
                kind
            );
        }
    }

    #[tokio::test]
    async fn input_and_provider_errors_are_reported() {
        let provider = FakeProvider(Err("offline provider failed"));
        let err = dispatch_gcloud_adc_with_provider(
            &provider,
            "check_auth_status",
            &serde_json::json!({"unexpected": true}),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"));
        let err = dispatch_gcloud_adc_with_provider(
            &provider,
            "check_auth_status",
            &serde_json::json!({}),
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "offline provider failed");
    }

    struct PendingProvider;

    #[async_trait]
    impl AdcStatusProvider for PendingProvider {
        async fn check_auth_status(&self) -> Result<AdcAuthStatus> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn provider_probe_has_a_bounded_deadline() {
        let value = dispatch_gcloud_adc_with_provider_timeout(
            &PendingProvider,
            "check_auth_status",
            &serde_json::json!({}),
            std::time::Duration::from_millis(1),
        )
        .await
        .unwrap();
        assert_eq!(value["validation"], "provider_unavailable");
        assert_eq!(value["authenticated"], false);
        assert_eq!(value["failure"]["retryable"], true);
    }

    #[test]
    fn method_schema_has_typed_input_and_output() {
        let method = &gcloud_adc_schema().methods["check_auth_status"];
        assert_eq!(method.args["type"], "object");
        assert_eq!(method.returns.as_ref().unwrap()["type"], "object");
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(GcloudAdcState)).unwrap();
        let mut stack = vec![&raw];
        while let Some(node) = stack.pop() {
            if let Some(subid) = node.get("x-oscal-subid").and_then(|v| v.as_str()) {
                validate_subid(subid).unwrap();
            }
            if let Some(props) = node.get("properties").and_then(|v| v.as_object()) {
                stack.extend(props.values());
            }
            if let Some(defs) = node
                .get("$defs")
                .or_else(|| node.get("definitions"))
                .and_then(|v| v.as_object())
            {
                stack.extend(defs.values());
            }
        }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("gcloud_adc", |_ctx| std::sync::Arc::new(GcloudAdcPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "gcloud_adc",
        contract_sha256: "60f4089733eb921d4544bbbcbe1e3f70f44502913e223f3e2cc7068646e87eb4",
        annotations_json: r####"{
"group#3362d5c8420ac3a49ce24dfa5a39329c6ae2f91a4e03fe574bcb23d9bf38bac0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3362d5c8420ac3a49ce24dfa5a39329c6ae2f91a4e03fe574bcb23d9bf38bac0","st":[19,720,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/kind"]},
"group#01320d3fe222bcb745e0536fa153056831b03721ec65803d9d87b73f16f0b427":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01320d3fe222bcb745e0536fa153056831b03721ec65803d9d87b73f16f0b427","st":[1,1000,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/retryable"]},
"group#4720dc08f59a7842427e8ccaae35642ae334d02c9e0bc0199a18b5751fdbf8b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[20,980],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"4720dc08f59a7842427e8ccaae35642ae334d02c9e0bc0199a18b5751fdbf8b0","st":[20,990,3],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/message"]},
"group#e12da1bafeba47c162aa2cd791b9ec574188f95dbac1acd515e1c1355563569d":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e12da1bafeba47c162aa2cd791b9ec574188f95dbac1acd515e1c1355563569d","st":[1,990,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/authenticated","state#/fields/status/field_type/object/authenticated"]},
"group#1eaf887155a7a89a64fcbb1bf99cb4f8fcefc44483fadf7c59a3bcbecc466e99":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1eaf887155a7a89a64fcbb1bf99cb4f8fcefc44483fadf7c59a3bcbecc466e99","st":[65,900,3],"unstructured":"unresolved","targets":["state#/fields/status"]},
"group#581dc733259ef283ab0324485f0384ad0f2e61333c07d072b37d8bc4af379596":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"581dc733259ef283ab0324485f0384ad0f2e61333c07d072b37d8bc4af379596","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/configured"]},
"group#418d852c4c77a3d2df4cd0b284f877ff5fd26608538434f91869a659a901eb44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"418d852c4c77a3d2df4cd0b284f877ff5fd26608538434f91869a659a901eb44","st":[65,990,3],"unstructured":"unresolved","targets":["state#/fields/status/field_type/object/failure"]},
"group#427cadd7b5d8ec686b4ea4baa3f4d6347500016da2f5393450d478015f76fbae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"427cadd7b5d8ec686b4ea4baa3f4d6347500016da2f5393450d478015f76fbae","st":[19,880,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/failure/field_type/object/kind"]},
"group#50a2192df966270b15cf049d14b975f60f3d4567ad0d1c3b3c0befd182890ada":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"identity_access","ip":[30,970],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50a2192df966270b15cf049d14b975f60f3d4567ad0d1c3b3c0befd182890ada","st":[20,830,3],"unstructured":"yes","targets":["state#/fields/status/field_type/object/failure/field_type/object/message"]},
"group#211c5b38d148e9bda4e6a76277df9146d6011ba40d794b576ae50f3a5784f9b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"211c5b38d148e9bda4e6a76277df9146d6011ba40d794b576ae50f3a5784f9b0","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/failure/field_type/object/retryable"]},
"group#054715257a194d08ddf7637e58f98153797388e3af764cdf55172694ee07a7c4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"054715257a194d08ddf7637e58f98153797388e3af764cdf55172694ee07a7c4","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/status/field_type/object/provider"]},
"group#f43c7b758b8f8c0510cdfaa1c583a67b973a485609efe0461ce493b5da7c7e4b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f43c7b758b8f8c0510cdfaa1c583a67b973a485609efe0461ce493b5da7c7e4b","st":[64,440,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/validation"]},
"group#b7a3b17a6ef8f2fb7ecd02544d9240a892caa928f02fc0bd26b2da4e5f5555f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"identity_access","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7a3b17a6ef8f2fb7ecd02544d9240a892caa928f02fc0bd26b2da4e5f5555f1","st":[64,380,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/validation/field_type/one_of/0"]},
"group#ba4687e1b29abad98510213137ab6ce53c9815e4a4262392525d7c48b19dff2a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba4687e1b29abad98510213137ab6ce53c9815e4a4262392525d7c48b19dff2a","st":[64,410,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/validation/field_type/one_of/1"]},
"group#4034c89d267b6999301918d5e8927c93c7ea33dc7a30815db63b96a8cccfb357":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[20,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4034c89d267b6999301918d5e8927c93c7ea33dc7a30815db63b96a8cccfb357","st":[65,1000,2],"unstructured":"no","targets":["method_input:check_auth_status#/methods/check_auth_status/args"]},
"group#3335b0d2d79b73b37044b6053ab462c175ced3a9761c856bb96ce3f69d11b6b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3335b0d2d79b73b37044b6053ab462c175ced3a9761c856bb96ce3f69d11b6b7","st":[58,1000,2],"unstructured":"no","targets":["method_input:check_auth_status#/methods/check_auth_status/args/additionalProperties"]},
"group#48b94c2dd89c60a361eac78844b9b0d78eaa484788de1f080897f20f2dc51c8f":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5117","chunk_sha256":"119499bb610b8286e86241bbcc244225fd6a01f59571a5837c24274dd8c25186","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"48b94c2dd89c60a361eac78844b9b0d78eaa484788de1f080897f20f2dc51c8f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns"]},
"group#b64d5f850719528a945d6dd9f0f9e012b13d4bb5be59cd5642d273d577692d8b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b64d5f850719528a945d6dd9f0f9e012b13d4bb5be59cd5642d273d577692d8b","st":[19,470,3],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcFailureKind"]},
"group#29af39ef8186170602d7aa42d790123c311059e52fbcc70d93f07b5f52b1e21f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[10,990],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29af39ef8186170602d7aa42d790123c311059e52fbcc70d93f07b5f52b1e21f","st":[65,980,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure"]},
"group#0e4540fcb83c7e707eb5667d7daa67edef21a149c495201411cbc9f468bedcc3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e4540fcb83c7e707eb5667d7daa67edef21a149c495201411cbc9f468bedcc3","st":[58,1000,2],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/additionalProperties"]},
"group#78190414e119e509ec1a52328db48bfead753b37fd60e6421111335ad79bb5d8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78190414e119e509ec1a52328db48bfead753b37fd60e6421111335ad79bb5d8","st":[58,320,3],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState"]},
"group#3e849e5b1c8bef3bda3c65873185e172cd8a2236da3f396fa547216e2d295d7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e849e5b1c8bef3bda3c65873185e172cd8a2236da3f396fa547216e2d295d7e","st":[58,1000,2],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState/oneOf/0"]},
"group#0d3ba22d56455ae7be4d2482d9bd0eaeae9ed60a0ffaa72d47d7b4ad1f8833a8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d3ba22d56455ae7be4d2482d9bd0eaeae9ed60a0ffaa72d47d7b4ad1f8833a8","st":[58,1000,2],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState/oneOf/1"]},
"group#6b46ef99e06cbf233df74d50fd06c7e997f72c49dc79ff807ea2670c77480e35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b46ef99e06cbf233df74d50fd06c7e997f72c49dc79ff807ea2670c77480e35","st":[58,1000,2],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/additionalProperties"]},
"group#881f1549b6f75745a9a2b1f9603d8167149c9e6a926b9460299d9ee6bebf6f60":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"881f1549b6f75745a9a2b1f9603d8167149c9e6a926b9460299d9ee6bebf6f60","st":[1,1000,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/configured"]},
"group#4dee314f11687f8e29ed42ef765ee4168373ba6eb6368dc156d4f36725be298c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dee314f11687f8e29ed42ef765ee4168373ba6eb6368dc156d4f36725be298c","st":[65,890,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure"]},
"group#a0a8bacf6ad3186907c9593ae444cc4a7706f8e3869b775e3eaa07fe8c9e4f85":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"identity_access","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0a8bacf6ad3186907c9593ae444cc4a7706f8e3869b775e3eaa07fe8c9e4f85","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure/anyOf/0"]},
"group#87e51355c872896bbd0fd671aa64dff82f61ab40706f23fa8804ca0442a8a7bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87e51355c872896bbd0fd671aa64dff82f61ab40706f23fa8804ca0442a8a7bd","st":[40,1000,2],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure/anyOf/1"]},
"group#1f9887d352a6f2c1884a46e1757515c9f34fbfd7dac881d7ccd683218a80ca98":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[50,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f9887d352a6f2c1884a46e1757515c9f34fbfd7dac881d7ccd683218a80ca98","st":[66,500,3],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/provider"]},
"group#d6a971c7ef584789667a7db6777292dd333470cad4d9ce37a666bb75f8bdb089":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6a971c7ef584789667a7db6777292dd333470cad4d9ce37a666bb75f8bdb089","st":[59,440,3],"unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/validation"]}
}"####,
    }
}
// End source-owned Jev field context.
