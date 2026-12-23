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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b6378474bcc6f160088a5fa8adf7ff5c01b5293e0b4d882849f2724c6f1cb49","unstructured":"no"} */ pub kind: AdcFailureKind,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48715e264941fd9a29a8ca449828772539066c8f018ed99819146ec90c0d0ead","unstructured":"no"} */ pub retryable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[20,980],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"e7f02dc8ca99b1bae5a9dfcf62658d1ebed3b14cf437110a7d878f24f9d0d50f","unstructured":"yes"} */ pub message: String,
}

/// Provider-backed ADC status. Tokens and credential fields are intentionally
/// absent from this public contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdcAuthStatus {
    pub provider: String,
    pub configured: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b2b492a16c73cfa4f08d9f55548c8851b8d8e7e5c3c2eebfdf3062eeaffb6c2e","unstructured":"no"} */ /// True only after Google issued an access token.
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
"group#9b6378474bcc6f160088a5fa8adf7ff5c01b5293e0b4d882849f2724c6f1cb49":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b6378474bcc6f160088a5fa8adf7ff5c01b5293e0b4d882849f2724c6f1cb49","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/kind"]},
"group#48715e264941fd9a29a8ca449828772539066c8f018ed99819146ec90c0d0ead":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48715e264941fd9a29a8ca449828772539066c8f018ed99819146ec90c0d0ead","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/retryable"]},
"group#e7f02dc8ca99b1bae5a9dfcf62658d1ebed3b14cf437110a7d878f24f9d0d50f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[20,980],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"e7f02dc8ca99b1bae5a9dfcf62658d1ebed3b14cf437110a7d878f24f9d0d50f","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/properties/message"]},
"group#b2b492a16c73cfa4f08d9f55548c8851b8d8e7e5c3c2eebfdf3062eeaffb6c2e":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b2b492a16c73cfa4f08d9f55548c8851b8d8e7e5c3c2eebfdf3062eeaffb6c2e","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/authenticated","state#/fields/status/field_type/object/authenticated"]},
"group#6444fa0b5ba48eb03465c14ab234ee9067789b1ec5524b564b78308306423af1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6444fa0b5ba48eb03465c14ab234ee9067789b1ec5524b564b78308306423af1","unstructured":"unresolved","targets":["state#/fields/status"]},
"group#15b34312ba050d053368c4c3722c5ff1b96f73e8387f9dc11806c557b7af5e76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15b34312ba050d053368c4c3722c5ff1b96f73e8387f9dc11806c557b7af5e76","unstructured":"no","targets":["state#/fields/status/field_type/object/configured"]},
"group#a99b6283f71950615941286a87ff2778e10da3cf96db46903012a47f260d733d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a99b6283f71950615941286a87ff2778e10da3cf96db46903012a47f260d733d","unstructured":"unresolved","targets":["state#/fields/status/field_type/object/failure"]},
"group#05adbd7cefcbfcc441d8190150cfbb97c3fffde7073bba2698e7b98158ddd831":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05adbd7cefcbfcc441d8190150cfbb97c3fffde7073bba2698e7b98158ddd831","unstructured":"no","targets":["state#/fields/status/field_type/object/failure/field_type/object/kind"]},
"group#57291b1834651a3562039ab3048dc25ec002a2b3c9f0fcb9531cc5d8be9e96f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"identity_access","ip":[30,970],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57291b1834651a3562039ab3048dc25ec002a2b3c9f0fcb9531cc5d8be9e96f6","unstructured":"yes","targets":["state#/fields/status/field_type/object/failure/field_type/object/message"]},
"group#9fe0022b92a0b9f3497e0c068b0bbb8f331c49ae31c517a5f0b5037b574a5db7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fe0022b92a0b9f3497e0c068b0bbb8f331c49ae31c517a5f0b5037b574a5db7","unstructured":"no","targets":["state#/fields/status/field_type/object/failure/field_type/object/retryable"]},
"group#06af44a6a8fc64d6ff97a07c25e5dfa03d482a31b6a904db6a1ed63fc581b0c4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[10,990],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06af44a6a8fc64d6ff97a07c25e5dfa03d482a31b6a904db6a1ed63fc581b0c4","unstructured":"yes","targets":["state#/fields/status/field_type/object/provider"]},
"group#1ad22ebc372ede464180bd8618372d4e00cbeec17293789419b31849c9818565":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ad22ebc372ede464180bd8618372d4e00cbeec17293789419b31849c9818565","unstructured":"no","targets":["state#/fields/status/field_type/object/validation"]},
"group#f1135b7a4561424610776f262df7cb08ea6d2d9cf79257e84becdd883b728d0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"identity_access","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1135b7a4561424610776f262df7cb08ea6d2d9cf79257e84becdd883b728d0e","unstructured":"no","targets":["state#/fields/status/field_type/object/validation/field_type/one_of/0"]},
"group#0c21dd4a890f77ec3a684b71f0b3e870473eee70e81ccf867a486ef34a86171b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"identity_access","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c21dd4a890f77ec3a684b71f0b3e870473eee70e81ccf867a486ef34a86171b","unstructured":"no","targets":["state#/fields/status/field_type/object/validation/field_type/one_of/1"]},
"group#648f779ec145bddfb6284008541f1ed0b69b997ac710ff74915a8f9f71bdaaa2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[20,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"648f779ec145bddfb6284008541f1ed0b69b997ac710ff74915a8f9f71bdaaa2","unstructured":"no","targets":["method_input:check_auth_status#/methods/check_auth_status/args"]},
"group#5bb893ae75d5412a068a0cc5b231be07cdcb481a105dfc0c7b5349ed4cfac848":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5bb893ae75d5412a068a0cc5b231be07cdcb481a105dfc0c7b5349ed4cfac848","unstructured":"no","targets":["method_input:check_auth_status#/methods/check_auth_status/args/additionalProperties"]},
"group#7291f11afc2ad5c35e0b3e81152a973b61553f2067cfa94ea6d38b3bed13fdcb":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5117","chunk_sha256":"119499bb610b8286e86241bbcc244225fd6a01f59571a5837c24274dd8c25186","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7291f11afc2ad5c35e0b3e81152a973b61553f2067cfa94ea6d38b3bed13fdcb","unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns"]},
"group#03566b63e5814a7140758e187b073cd582179eec58823246f445180bbbe6acfd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"03566b63e5814a7140758e187b073cd582179eec58823246f445180bbbe6acfd","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcFailureKind"]},
"group#a28a738df330eacffb5aded081f931648a4e77d55255806efeac829783edc15b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[10,990],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a28a738df330eacffb5aded081f931648a4e77d55255806efeac829783edc15b","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure"]},
"group#9cd5557b0769ab8d752b4666dc7fdb1f218a8de4eae969af709ebbe9f41db7c6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9cd5557b0769ab8d752b4666dc7fdb1f218a8de4eae969af709ebbe9f41db7c6","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcProbeFailure/additionalProperties"]},
"group#aa6cd02924516e4e94618518f95b250204032413f6dcef4bd0264c8d8a4a72e7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa6cd02924516e4e94618518f95b250204032413f6dcef4bd0264c8d8a4a72e7","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState"]},
"group#fe4335d2f3c24ea4f4f1ba5bd9eba757d536c0ace05909535891a184c8343c33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe4335d2f3c24ea4f4f1ba5bd9eba757d536c0ace05909535891a184c8343c33","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState/oneOf/0"]},
"group#612f372007e52e8d5577f527fa3a2fcbedb5e9a76c6126d4fe047e8a8eb6cf98":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"612f372007e52e8d5577f527fa3a2fcbedb5e9a76c6126d4fe047e8a8eb6cf98","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/$defs/AdcValidationState/oneOf/1"]},
"group#1669020a46f37231f68277ee50a8f0487c13983bdedb2097e4fd49af29ea0a4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1669020a46f37231f68277ee50a8f0487c13983bdedb2097e4fd49af29ea0a4f","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/additionalProperties"]},
"group#48ef0624d5bfcada9be29362ead40af3425c1096007e59203522062f857fe770":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48ef0624d5bfcada9be29362ead40af3425c1096007e59203522062f857fe770","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/configured"]},
"group#2533d75f188c481ad10771018edf1ddbc9aba007a21e40e75241aafb8c7534d8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2533d75f188c481ad10771018edf1ddbc9aba007a21e40e75241aafb8c7534d8","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure"]},
"group#58249a0ea731d9f41d1d400774c23bb0e0d1842d287809236d151e8e9c2be91a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"identity_access","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58249a0ea731d9f41d1d400774c23bb0e0d1842d287809236d151e8e9c2be91a","unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure/anyOf/0"]},
"group#46a1afa101e6476e20b67d2f1aa60f191ec07bbdcaa30884cd17a60a33121ade":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46a1afa101e6476e20b67d2f1aa60f191ec07bbdcaa30884cd17a60a33121ade","unstructured":"no","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/failure/anyOf/1"]},
"group#4bf7d012f7aa6e4afd77c37a334484f7442a87ee30c67753c45ef0d5ec14be8e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[50,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4bf7d012f7aa6e4afd77c37a334484f7442a87ee30c67753c45ef0d5ec14be8e","unstructured":"yes","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/provider"]},
"group#dd30cd26cc10f5fb172798b7f76e183da43f7b9e52588770725fdf576d0c5c34":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd30cd26cc10f5fb172798b7f76e183da43f7b9e52588770725fdf576d0c5c34","unstructured":"unresolved","targets":["method_result:check_auth_status#/methods/check_auth_status/returns/properties/validation"]}
}"####,
    }
}
// End source-owned Jev field context.
