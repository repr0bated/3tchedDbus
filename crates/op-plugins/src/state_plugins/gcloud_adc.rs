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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad71ab375d5e0691d670a85ebf95c4d05732acf1cd209395f336b152e2daa111","unstructured":"no"} */ pub kind: AdcFailureKind,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69398c54dad40dbdf03b1f26ed819ef552995273fb16f9e6cca78688d80b5518","unstructured":"no"} */ pub retryable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b3b4d7b2c57f221d0e11dbfcde86283f35b4c4996bfceaf35f23e92906f53fff","unstructured":"yes"} */ pub message: String,
}

/// Provider-backed ADC status. Tokens and credential fields are intentionally
/// absent from this public contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdcAuthStatus {
    pub provider: String,
    pub configured: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"67d2bd915fae7b306a95146e812309e753629cc87442445744017ce57b6a2728","unstructured":"no"} */ /// True only after Google issued an access token.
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
"group#ad71ab375d5e0691d670a85ebf95c4d05732acf1cd209395f336b152e2daa111":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad71ab375d5e0691d670a85ebf95c4d05732acf1cd209395f336b152e2daa111","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/kind"]},
"group#69398c54dad40dbdf03b1f26ed819ef552995273fb16f9e6cca78688d80b5518":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69398c54dad40dbdf03b1f26ed819ef552995273fb16f9e6cca78688d80b5518","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/retryable"]},
"group#b3b4d7b2c57f221d0e11dbfcde86283f35b4c4996bfceaf35f23e92906f53fff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b3b4d7b2c57f221d0e11dbfcde86283f35b4c4996bfceaf35f23e92906f53fff","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/message"]},
"group#67d2bd915fae7b306a95146e812309e753629cc87442445744017ce57b6a2728":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"67d2bd915fae7b306a95146e812309e753629cc87442445744017ce57b6a2728","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/authenticated","state#/fields/status/field_type/object/authenticated"]},
"group#ed26679366304247323d92cdd82aaf52306da0b12d3418559b6d59a3d9096a61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed26679366304247323d92cdd82aaf52306da0b12d3418559b6d59a3d9096a61","unstructured":"unresolved","targets":["state#/fields/status"]},
"group#64bb262be7c1b2d33a47402f2d40b12a30b00f2b474fb075fb0c27390dd8408c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64bb262be7c1b2d33a47402f2d40b12a30b00f2b474fb075fb0c27390dd8408c","unstructured":"no","targets":["state#/fields/status/field_type/object/configured"]},
"group#dce840dc93eef502e64e0703b77f849a4701c167e51d3d5a58db4382a5ace4c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dce840dc93eef502e64e0703b77f849a4701c167e51d3d5a58db4382a5ace4c2","unstructured":"unresolved","targets":["state#/fields/status/field_type/object/failure"]},
"group#2356807211cc26de916b0b7f5624f32d998cadf6672ba35a1907f51db4cd3a5d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2356807211cc26de916b0b7f5624f32d998cadf6672ba35a1907f51db4cd3a5d","unstructured":"no","targets":["state#/fields/status/field_type/object/failure/field_type/object/kind"]},
"group#bd4896dee71bfc3a0f132ef0feed1cc4721e61a002e84e59166e6db82ab5b6cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd4896dee71bfc3a0f132ef0feed1cc4721e61a002e84e59166e6db82ab5b6cb","unstructured":"yes","targets":["state#/fields/status/field_type/object/failure/field_type/object/message"]},
"group#439b17b6cd3e7d01455045fa0bd35a83c0d75580120d1d7f52c8a040f762ae3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"439b17b6cd3e7d01455045fa0bd35a83c0d75580120d1d7f52c8a040f762ae3a","unstructured":"no","targets":["state#/fields/status/field_type/object/failure/field_type/object/retryable"]},
"group#b6a19d06dd6a4e89b84bb667687c0737d53194a5efe32180c2f727607724ff6e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6a19d06dd6a4e89b84bb667687c0737d53194a5efe32180c2f727607724ff6e","unstructured":"yes","targets":["state#/fields/status/field_type/object/provider"]},
"group#888de3eba4411a156bb07e6778ccd7d971765a73dfd09ba07b47ee67f9c79dd8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"888de3eba4411a156bb07e6778ccd7d971765a73dfd09ba07b47ee67f9c79dd8","unstructured":"no","targets":["state#/fields/status/field_type/object/validation"]},
"group#4dc49e044ec5cf205454772575383848d4f6994e37577d47cd87de27804d2cd8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dc49e044ec5cf205454772575383848d4f6994e37577d47cd87de27804d2cd8","unstructured":"no","targets":["state#/fields/status/field_type/object/validation/field_type/one_of/0"]},
"group#813a74ebf9b37304ca5283a3fefedaf8e00f0aa1ac232f3c430be9478ff5eaf0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"813a74ebf9b37304ca5283a3fefedaf8e00f0aa1ac232f3c430be9478ff5eaf0","unstructured":"no","targets":["state#/fields/status/field_type/object/validation/field_type/one_of/1"]},
"group#8dffbedadc590d5f00f6ba293da5838c6d02c11bf66c558f09c72c35d1dfb24e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8dffbedadc590d5f00f6ba293da5838c6d02c11bf66c558f09c72c35d1dfb24e","unstructured":"no","targets":["method_input:check_auth_status#/methods/check_auth_status/args"]},
"group#6e3569f30b72ebd5bc020985d00b7d42b09e2789419cc0a42e25cfdf97e94f9c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e3569f30b72ebd5bc020985d00b7d42b09e2789419cc0a42e25cfdf97e94f9c","unstructured":"no","targets":["method_input:check_auth_status#/methods/check_auth_status/args/additionalProperties"]},
"group#cadcf50c49fbde8bf2e94a80d510fee41198d3f9b46b9c94dea5dc07736424f7":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5117","chunk_sha256":"119499bb610b8286e86241bbcc244225fd6a01f59571a5837c24274dd8c25186","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"cadcf50c49fbde8bf2e94a80d510fee41198d3f9b46b9c94dea5dc07736424f7","unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns"]},
"group#993264276a9540e88344e871d3aa83348281e6b350371e95f5e0fb7245c5e177":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"993264276a9540e88344e871d3aa83348281e6b350371e95f5e0fb7245c5e177","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcFailureKind"]},
"group#17bdc0966af52667206d3a96c4c584c1c7476066b1fb2d6e235eeb1b93005710":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17bdc0966af52667206d3a96c4c584c1c7476066b1fb2d6e235eeb1b93005710","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure"]},
"group#9799dc91169f129ad6cd4fdc6aac593929758b0f912354fd1fe539e950cdd4f6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9799dc91169f129ad6cd4fdc6aac593929758b0f912354fd1fe539e950cdd4f6","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/additionalProperties"]},
"group#e350ba6c2ac7d0dddb88b16dca91cb7a2a96916ffd338e946d8dacb426facbc5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e350ba6c2ac7d0dddb88b16dca91cb7a2a96916ffd338e946d8dacb426facbc5","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState"]},
"group#058b01396c478d71dd38dcbb81892bd7fbe48cb4d1ccb042b196073a924d5dcb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"058b01396c478d71dd38dcbb81892bd7fbe48cb4d1ccb042b196073a924d5dcb","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState/oneOf/0"]},
"group#9541514924318ea1308b0d1dd71a855972127047c5271efb8ad91bff1781bd28":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9541514924318ea1308b0d1dd71a855972127047c5271efb8ad91bff1781bd28","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState/oneOf/1"]},
"group#d3cdc91fbaa3637fb298ceb1df34056c1753cc4bbca443a6e1649bb3f25b940a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3cdc91fbaa3637fb298ceb1df34056c1753cc4bbca443a6e1649bb3f25b940a","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/additionalProperties"]},
"group#2d19755531c12f85af4b66bab4fcb878af6c04d6c14fc39151210755ae3b74f7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d19755531c12f85af4b66bab4fcb878af6c04d6c14fc39151210755ae3b74f7","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/configured"]},
"group#b9fc38fdba5c5648504a4462ff1d1714b4deb24acc321479710e27760cd74437":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9fc38fdba5c5648504a4462ff1d1714b4deb24acc321479710e27760cd74437","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure"]},
"group#b2fa140ed09faf4a152b59ff1f7cf82c9926aa915d40ee29c1a2ad3a0d7e9fc7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2fa140ed09faf4a152b59ff1f7cf82c9926aa915d40ee29c1a2ad3a0d7e9fc7","unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure/anyOf/0"]},
"group#e31942477c3fe1158a00b67e049e125a11c1c6b18d5b9b79de8f5fb93868cb44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e31942477c3fe1158a00b67e049e125a11c1c6b18d5b9b79de8f5fb93868cb44","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure/anyOf/1"]},
"group#bf99bc0f00240476e5e5dd8bc0fe8e1f58751cd50592e78a0f4b0bf37c15fcb5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf99bc0f00240476e5e5dd8bc0fe8e1f58751cd50592e78a0f4b0bf37c15fcb5","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/provider"]},
"group#8cfd922619282c237d28e82b81a4e1f704aafdb9cba771d62e28d89280e56688":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cfd922619282c237d28e82b81a4e1f704aafdb9cba771d62e28d89280e56688","unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/validation"]}
}"####,
    }
}
// End source-owned Jev field context.
