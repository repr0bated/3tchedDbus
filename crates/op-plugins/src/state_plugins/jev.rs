//! `jev`: TypeSafe System One judgment through the `jev` binary (built in the
//! Kiroween repository's `sdk/`).
//!
//! Each method is one command of the installed binary. The `ai_sdk` and
//! `chat_sdk` arms call `dispatch` in-process to judge generated text; they
//! never `call_nested` into this method. Other callers use the D-Bus method.

use anyhow::Result;
use op_state_store::MethodDecl;
use serde_json::Value;

use super::sdk_cli::{CaptureSlot, Commands, SdkCliKind, SdkCliPlugin, SdkCliState, command};

pub const PLUGIN_NAME: &str = "jev";

static KIND: SdkCliKind = SdkCliKind {
    plugin_name: PLUGIN_NAME,
    env_var: "JEV_BIN",
    installed: "/usr/local/libexec/op-dbus/sdk/jev",
    commands: Commands::Declared(methods),
    subsidiary: false,
    bridge_methods: Vec::<MethodDecl>::new,
};

/// One question. `type` names the question kind (`noul` here).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct JudgeQuestion {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8afe057a0df49d2d65eb77c83ccac47974f53b8475cc14545fc475ec2e210207","unstructured":"yes"} */ #[serde(rename = "type")]
    #[schemars(length(min = 1))]
    pub kind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1aae4af784eb150c6bf3091cc7b469df2de340023e9fdeca07c1aaae6aa63d19","unstructured":"yes"} */ #[schemars(length(min = 1))]
    pub instructions: String,
    #[serde(flatten)]
    pub fields: serde_json::Map<String, Value>,
}

/// The state to judge and the questions asked about it, all in one call.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JudgeInput {
    pub state: serde_json::Map<String, Value>,
    pub questions: std::collections::BTreeMap<String, JudgeQuestion>,
}

/// One answer per question id.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JudgeOutput {
    #[schemars(length(min = 1))]
    pub model: String,
    pub answers: serde_json::Map<String, Value>,
}

fn methods() -> Vec<MethodDecl> {
    vec![command::<JudgeInput, JudgeOutput>(PLUGIN_NAME, "judge")]
}

static CAPTURED: CaptureSlot = CaptureSlot::new();

pub fn prepare_schema_capture() -> std::result::Result<(), super::sdk_cli::PrepareError> {
    CAPTURED.prepare(&KIND)
}

/// Build-script only. Does not run the binary and does not read the live catalog.
pub fn prepare_build_contract() {
    CAPTURED.prepare_build_contract(&KIND);
}

pub async fn dispatch(method: &str, value: &Value, source: &SdkCliState) -> Result<Value> {
    let judgment = super::sdk_cli::dispatch(method, value, source, &KIND).await?;
    anyhow::ensure!(
        judgment
            .get("model")
            .and_then(Value::as_str)
            .is_some_and(|model| !model.is_empty())
            && judgment.get("answers").is_some_and(Value::is_object),
        "jev {method} output is missing model or answers"
    );
    Ok(judgment)
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| {
        std::sync::Arc::new(SdkCliPlugin {
            kind: &KIND,
            captured: &CAPTURED,
        })
    })
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "jev",
        contract_sha256: "2a74980629e6c3efdc7743535193e359144805315021ebe38e388912d3934c4a",
        annotations_json: r####"{
"group#8afe057a0df49d2d65eb77c83ccac47974f53b8475cc14545fc475ec2e210207":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8afe057a0df49d2d65eb77c83ccac47974f53b8475cc14545fc475ec2e210207","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/type"]},
"group#1aae4af784eb150c6bf3091cc7b469df2de340023e9fdeca07c1aaae6aa63d19":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1aae4af784eb150c6bf3091cc7b469df2de340023e9fdeca07c1aaae6aa63d19","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/instructions"]},
"group#7f3ed6e8991ec61556e9519f8f1cd2b50754897227f2ce72cfdf55a468eacf35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f3ed6e8991ec61556e9519f8f1cd2b50754897227f2ce72cfdf55a468eacf35","unstructured":"yes","targets":["state#/fields/binary"]},
"group#ca8a50608310803c94f22cca635038f5d2ac93dc1cb11fd23ece487f032317fa":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45dd0d3054f2d37f02d96b36_structured-v3_3","chunk_sha256":"ca730eca64afb724e8b6d9a9353384e8a35fecc45065a1bdb266cc8bc6b08b3b","source_sha256":"f497baad251d5b629c5153960ab53c92b796859bd0ab142264177109ceaf6a3e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-package/v1.md","version_id":"ver_45dd0d3054f2d37f02d96b36"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"ca8a50608310803c94f22cca635038f5d2ac93dc1cb11fd23ece487f032317fa","unstructured":"yes","targets":["state#/fields/binary_sha256"]},
"group#f0788711698953de01d23946efd1cc2d093948743065d8dd856838afff8cdbfb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0788711698953de01d23946efd1cc2d093948743065d8dd856838afff8cdbfb","unstructured":"yes","targets":["state#/fields/surface"]},
"group#dee338939e1249e0686d0b8a293b06cde6323e577128be3a5f564bd3b8f4fc0f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dee338939e1249e0686d0b8a293b06cde6323e577128be3a5f564bd3b8f4fc0f","unstructured":"yes","targets":["method_input:judge#/methods/judge/args"]},
"group#54ce3d2192d55bba3797c21d78a7e9ef4cd03149ac83147a74d8c83e8b5359b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54ce3d2192d55bba3797c21d78a7e9ef4cd03149ac83147a74d8c83e8b5359b5","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion"]},
"group#174a11784de6e201f9aabc77cf7548683c7355145f33858586b54451cf1f3ea9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"174a11784de6e201f9aabc77cf7548683c7355145f33858586b54451cf1f3ea9","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/additionalProperties"]},
"group#5b1eed2b34d6f7195c0de4c5678a1742085e0228625477c97b83beea3a369322":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b1eed2b34d6f7195c0de4c5678a1742085e0228625477c97b83beea3a369322","unstructured":"no","targets":["method_input:judge#/methods/judge/args/additionalProperties"]},
"group#c1ff62d878ba83d358ef07fb69db9ec84a748414d3bcd6fcbe8bf1cedecc6aa7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1ff62d878ba83d358ef07fb69db9ec84a748414d3bcd6fcbe8bf1cedecc6aa7","unstructured":"unresolved","targets":["method_input:judge#/methods/judge/args/properties/questions"]},
"group#3ebdcf33ecd8ef46650dac4ef78d49b51a54b7a4866a2877555fc989c2d4a4bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ebdcf33ecd8ef46650dac4ef78d49b51a54b7a4866a2877555fc989c2d4a4bb","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/questions/additionalProperties"]},
"group#defcad932487a66b01210b2b92af888ab01f73ccb6db797f287af3b1395a0e66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"defcad932487a66b01210b2b92af888ab01f73ccb6db797f287af3b1395a0e66","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/state"]},
"group#06d16ed02a598d82e563bd78d8731908c913b5f9d98217ff889dcdbd3e531d8e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06d16ed02a598d82e563bd78d8731908c913b5f9d98217ff889dcdbd3e531d8e","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/state/additionalProperties"]},
"group#48cd1f20fafe7d219a0ef20f6ec46ff75568c924e4886a6cd67f9dc78d152ad7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48cd1f20fafe7d219a0ef20f6ec46ff75568c924e4886a6cd67f9dc78d152ad7","unstructured":"yes","targets":["method_result:judge#/methods/judge/returns"]},
"group#52c2de151a5c1574b89592e22e1f0c38bc7e685b3fa06158aa53384f074680f0":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_30","chunk_sha256":"45ae2d71bf96df26252eff00fa70f27bbc686716cdd6406b7651f91bb0880c63","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"52c2de151a5c1574b89592e22e1f0c38bc7e685b3fa06158aa53384f074680f0","unstructured":"no","targets":["method_result:judge#/methods/judge/returns/additionalProperties"]},
"group#13689698d145f78144a8059275990ec90c81124b970de1692272ebba63df9ecf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"13689698d145f78144a8059275990ec90c81124b970de1692272ebba63df9ecf","unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/answers"]},
"group#15ca299f91e42d13d20ee0aca7a278844bc9e1f0de52cde87c051e28bb5af1da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15ca299f91e42d13d20ee0aca7a278844bc9e1f0de52cde87c051e28bb5af1da","unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/answers/additionalProperties"]},
"group#b202d30a12c24544d22ab80e8936976121ed91e280178bc97e3dc52d33952d56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b202d30a12c24544d22ab80e8936976121ed91e280178bc97e3dc52d33952d56","unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/model"]}
}"####,
    }
}
// End source-owned Jev field context.
