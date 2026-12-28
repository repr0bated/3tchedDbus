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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc6c78d09b3a7e87b8872d35526a12c6dbf4db415681cf8a49fa0c2b8d149478","st":[19,720,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ pub kind: AdcFailureKind,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"605af3e57acbd326ecbde3be566bbf56e6ba4c2c3e6e656f2b8f1bd5c154adeb","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub retryable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[20,980],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c8fd03aa1c7e7f546d7b385294ddc21a24117d6cbefb25356c1d5f99bba379ca","st":[20,990,3],"unstructured":"yes","semantic_type_hint":"error_message"} */ pub message: String,
}

/// Provider-backed ADC status. Tokens and credential fields are intentionally
/// absent from this public contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdcAuthStatus {
    pub provider: String,
    pub configured: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a0b4f6dfc9bc028b4df0d19c3ac6530929b5d2cb88fbe54213cef655d3ac8667","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True only after Google issued an access token.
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
"group#cc6c78d09b3a7e87b8872d35526a12c6dbf4db415681cf8a49fa0c2b8d149478":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc6c78d09b3a7e87b8872d35526a12c6dbf4db415681cf8a49fa0c2b8d149478","st":[19,720,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/kind"]},
"group#605af3e57acbd326ecbde3be566bbf56e6ba4c2c3e6e656f2b8f1bd5c154adeb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"605af3e57acbd326ecbde3be566bbf56e6ba4c2c3e6e656f2b8f1bd5c154adeb","st":[1,1000,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/retryable"]},
"group#c8fd03aa1c7e7f546d7b385294ddc21a24117d6cbefb25356c1d5f99bba379ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[20,980],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c8fd03aa1c7e7f546d7b385294ddc21a24117d6cbefb25356c1d5f99bba379ca","st":[20,990,3],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/message"]},
"group#a0b4f6dfc9bc028b4df0d19c3ac6530929b5d2cb88fbe54213cef655d3ac8667":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a0b4f6dfc9bc028b4df0d19c3ac6530929b5d2cb88fbe54213cef655d3ac8667","st":[1,990,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/authenticated","state#/fields/status/field_type/object/authenticated"]},
"group#5095a7a2825f5e46d528bff5a74ed5cf3c32e05da4f333683679ba2761194557":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5095a7a2825f5e46d528bff5a74ed5cf3c32e05da4f333683679ba2761194557","st":[65,900,3],"unstructured":"unresolved","targets":["state#/fields/status"]},
"group#fcd1c769e1d55cb8446f3a53785a6023222f533e5bea27fcc75e748acef008a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcd1c769e1d55cb8446f3a53785a6023222f533e5bea27fcc75e748acef008a3","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/configured"]},
"group#20a10f76b5959ff12243a4fe5cd0e13175944a851ae3b78d557881dcc284d29d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20a10f76b5959ff12243a4fe5cd0e13175944a851ae3b78d557881dcc284d29d","st":[65,990,3],"unstructured":"unresolved","targets":["state#/fields/status/field_type/object/failure"]},
"group#129b37ad8c511e7d36c8919ee60ca4d7fa9286f70492b48f84b9e3490a61758e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"129b37ad8c511e7d36c8919ee60ca4d7fa9286f70492b48f84b9e3490a61758e","st":[19,880,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/failure/field_type/object/kind"]},
"group#0b0054cecea4713a0766c8972b9579fd5b1ff18de00d8026d76c8f2df812d923":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"identity_access","ip":[30,970],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b0054cecea4713a0766c8972b9579fd5b1ff18de00d8026d76c8f2df812d923","st":[20,830,3],"unstructured":"yes","targets":["state#/fields/status/field_type/object/failure/field_type/object/message"]},
"group#8848b09c7546165847d0a44cc67be398aff5b1f4c0ed05205fa0275c29a3e039":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8848b09c7546165847d0a44cc67be398aff5b1f4c0ed05205fa0275c29a3e039","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/failure/field_type/object/retryable"]},
"group#707a20bbeed9497b646e6b2bbd77a8c3ceb2cebee2b149b04453c0dc9f0f163e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"707a20bbeed9497b646e6b2bbd77a8c3ceb2cebee2b149b04453c0dc9f0f163e","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/status/field_type/object/provider"]},
"group#311d64cd4947213328e468a0c613bf4281c4c8a97a08c9b6a013e0b5f9d7056e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"311d64cd4947213328e468a0c613bf4281c4c8a97a08c9b6a013e0b5f9d7056e","st":[64,440,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/validation"]},
"group#b30f99c42475f03b7fa7a8d563611095ba1b848edd7e545e3779865d1d7d807e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"identity_access","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b30f99c42475f03b7fa7a8d563611095ba1b848edd7e545e3779865d1d7d807e","st":[64,380,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/validation/field_type/one_of/0"]},
"group#7ed27c2c94e78c2cd67ef82d4bb55a111d2748e5c8052d9645e115c100afcd7f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ed27c2c94e78c2cd67ef82d4bb55a111d2748e5c8052d9645e115c100afcd7f","st":[64,410,3],"unstructured":"no","targets":["state#/fields/status/field_type/object/validation/field_type/one_of/1"]},
"group#8f4a14fde8dd5d3dbf5cecb40a86d10e56f812c5145e942e92a160dfd8e30645":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[20,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f4a14fde8dd5d3dbf5cecb40a86d10e56f812c5145e942e92a160dfd8e30645","st":[65,1000,2],"unstructured":"no","targets":["method_input:check_auth_status#/methods/check_auth_status/args"]},
"group#7e6926805a95b8b584055211e626552f7875347ccd389dc11ba5cd32daf4402d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7e6926805a95b8b584055211e626552f7875347ccd389dc11ba5cd32daf4402d","st":[58,1000,2],"unstructured":"no","targets":["method_input:check_auth_status#/methods/check_auth_status/args/additionalProperties"]},
"group#ee59df4acd5265ca6d345a4aa309c445aa53d6f3b9cfae6593b25b4c29367c7d":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5117","chunk_sha256":"119499bb610b8286e86241bbcc244225fd6a01f59571a5837c24274dd8c25186","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ee59df4acd5265ca6d345a4aa309c445aa53d6f3b9cfae6593b25b4c29367c7d","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns"]},
"group#9dbc0dc5fe2aba6e00be16e070950863a327f541321be0051b1b499690ea4b6a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9dbc0dc5fe2aba6e00be16e070950863a327f541321be0051b1b499690ea4b6a","st":[19,470,3],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcFailureKind"]},
"group#ffe2bf54c3a81a5f98402bb5e929a0d28aac814ab67569782fb4ca2f6afee7f3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[10,990],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ffe2bf54c3a81a5f98402bb5e929a0d28aac814ab67569782fb4ca2f6afee7f3","st":[65,980,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure"]},
"group#f3a110b61264ac3cd05f3cb405331eae69779dcb33565650069506018b61aaec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f3a110b61264ac3cd05f3cb405331eae69779dcb33565650069506018b61aaec","st":[58,1000,2],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/additionalProperties"]},
"group#f4d4e05ea1f59784bfbf79c9b7ec111042969c952b16b7cc4eeeff1654f737e5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4d4e05ea1f59784bfbf79c9b7ec111042969c952b16b7cc4eeeff1654f737e5","st":[58,320,3],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState"]},
"group#500b93c323f231541adbafde53b7e5d850ed13a383c7d968bf94e8b2cdaa1a58":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"500b93c323f231541adbafde53b7e5d850ed13a383c7d968bf94e8b2cdaa1a58","st":[58,1000,2],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState/oneOf/0"]},
"group#4cff11c292ce3ecfa9a93fb1618431e53d1c80cc8d87a67a51a16912c62de1e0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cff11c292ce3ecfa9a93fb1618431e53d1c80cc8d87a67a51a16912c62de1e0","st":[58,1000,2],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState/oneOf/1"]},
"group#6cb34a3c7c057d10f5cc15850dbd4c899c1e6972c7f238255e18cec53e1d2a18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cb34a3c7c057d10f5cc15850dbd4c899c1e6972c7f238255e18cec53e1d2a18","st":[58,1000,2],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/additionalProperties"]},
"group#4c910ef29703adaece54498cb76ba33dba52ca92fee19ed2b70c7e2268d17729":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c910ef29703adaece54498cb76ba33dba52ca92fee19ed2b70c7e2268d17729","st":[1,1000,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/configured"]},
"group#99259951ac1a589e93ef88e89064d9564f4c1da135534149511dd98304067ed8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99259951ac1a589e93ef88e89064d9564f4c1da135534149511dd98304067ed8","st":[65,890,3],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure"]},
"group#0ae3412be9899263b5590e83681ca97dddcecfc3126792ebc1d119a023190175":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"identity_access","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ae3412be9899263b5590e83681ca97dddcecfc3126792ebc1d119a023190175","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure/anyOf/0"]},
"group#b09ca40b6705d98baa6a8d85d83e397b1097791ea2c344deeef460b67adb542d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b09ca40b6705d98baa6a8d85d83e397b1097791ea2c344deeef460b67adb542d","st":[40,1000,2],"unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure/anyOf/1"]},
"group#8cdfddc3215ce15145f48fce3cb4d61b7154b8dfecc14f91ea3d11f4da756c42":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[50,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cdfddc3215ce15145f48fce3cb4d61b7154b8dfecc14f91ea3d11f4da756c42","st":[66,500,3],"unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/provider"]},
"group#50ec07236849b360933614923105939610a8cd813ea7da491d1242e1f43cd1f9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50ec07236849b360933614923105939610a8cd813ea7da491d1242e1f43cd1f9","st":[59,440,3],"unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/validation"]}
}"####,
    }
}
// End source-owned Jev field context.
