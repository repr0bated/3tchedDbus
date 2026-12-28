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
    version: "1.0.0",
    env_var: "JEV_BIN",
    installed: "/usr/local/libexec/op-dbus/sdk/jev",
    commands: Commands::Declared(methods),
    subsidiary: false,
    bridge_methods: Vec::<MethodDecl>::new,
};

/// One question. `type` names the question kind (`noul` here).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct JudgeQuestion {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc3cb5b23a7d2831077de1f23bbf13145460710a706f59013ee28e2f9c42c5a6","st":[66,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(rename = "type")]
    #[schemars(length(min = 1))]
    pub kind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"workflow_operation","ip":[60,950],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"13b0883587b61e197217e4c4574c4cbb6013dae06cfb4f55591d3237675d2a2d","st":[66,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[schemars(length(min = 1))]
    pub instructions: String,
    #[serde(flatten)]
    pub fields: serde_json::Map<String, Value>,
}

/// The state to judge and the questions asked about it, all in one call.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JudgeInput {
    pub state: serde_json::Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets: Option<std::collections::BTreeMap<String, JudgeImage>>,
    pub questions: std::collections::BTreeMap<String, JudgeQuestion>,
}

/// Explicit, owner-supplied evaluation capture; never read a path or a URL.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JudgeImage {
    #[serde(rename = "type")]
    pub kind: String,
    pub format: String,
    #[schemars(length(min = 4, max = 120000))]
    pub data_base64: String,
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
    let mut judgment = super::sdk_cli::dispatch(method, value, source, &KIND).await?;
    if let Some(assets) = value.get("assets").and_then(Value::as_object).filter(|a| !a.is_empty()) {
        // Older binaries silently dropped images. Never accept text-only scores
        // for an image request or expose internal transport fields to callers.
        let sent = judgment.as_object_mut().and_then(|output| output.remove("assets_sent"));
        anyhow::ensure!(
            sent.as_ref().and_then(Value::as_u64) == Some(assets.len() as u64),
            "pinned Jev client did not confirm image submission; discard visual scores"
        );
    }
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
        contract_sha256: "1e89500940f934dc62c9bdf4aea104b763852a608ebaab974b10bc6c2d87f411",
        annotations_json: r####"{
"group#fc3cb5b23a7d2831077de1f23bbf13145460710a706f59013ee28e2f9c42c5a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc3cb5b23a7d2831077de1f23bbf13145460710a706f59013ee28e2f9c42c5a6","st":[66,440,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/type"]},
"group#13b0883587b61e197217e4c4574c4cbb6013dae06cfb4f55591d3237675d2a2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"workflow_operation","ip":[60,950],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"13b0883587b61e197217e4c4574c4cbb6013dae06cfb4f55591d3237675d2a2d","st":[66,530,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/instructions"]},
"group#eab9bfc136c9299f6e660224dfb2660663738738228c0b469bd11e5c2462df73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[80,930],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eab9bfc136c9299f6e660224dfb2660663738738228c0b469bd11e5c2462df73","st":[0,680,3],"unstructured":"yes","targets":["state#/fields/binary"]},
"group#9e58b0525938672b99db8fecd1b36451b2e47fc3103facd50ba3ca1142237031":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45dd0d3054f2d37f02d96b36_structured-v3_3","chunk_sha256":"ca730eca64afb724e8b6d9a9353384e8a35fecc45065a1bdb266cc8bc6b08b3b","source_sha256":"f497baad251d5b629c5153960ab53c92b796859bd0ab142264177109ceaf6a3e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-package/v1.md","version_id":"ver_45dd0d3054f2d37f02d96b36"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":330,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"9e58b0525938672b99db8fecd1b36451b2e47fc3103facd50ba3ca1142237031","st":[26,1000,3],"unstructured":"yes","targets":["state#/fields/binary_sha256"]},
"group#66a7b14ebc4d451b964f26385da7f719b9bd1a5dcbcbb319cddefea8cd58dab0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"code_schema","ip":[180,840],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66a7b14ebc4d451b964f26385da7f719b9bd1a5dcbcbb319cddefea8cd58dab0","st":[65,690,3],"unstructured":"yes","targets":["state#/fields/surface"]},
"group#b42561daa67eb52e72faddbed6b781f510542209e30fdd666f1d3d34ecc98c1f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[230,780],"pii":[410,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b42561daa67eb52e72faddbed6b781f510542209e30fdd666f1d3d34ecc98c1f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args"]},
"group#20fdc5df778fdc18b6be5b81b2239005e0e700306dbf7e5694f644b2c3306491":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[80,930],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"20fdc5df778fdc18b6be5b81b2239005e0e700306dbf7e5694f644b2c3306491","st":[65,970,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion"]},
"group#68d137d4cc025dd96e7a8ee1f8308a878ba74c23691df0cb5f2a17b7a5935e63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[80,930],"pii":[350,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68d137d4cc025dd96e7a8ee1f8308a878ba74c23691df0cb5f2a17b7a5935e63","st":[58,320,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/additionalProperties"]},
"group#ae9c814485e28e277a11c6f7a997eb4e02042d33b8741cf4931d2875525be3d9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[40,960],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae9c814485e28e277a11c6f7a997eb4e02042d33b8741cf4931d2875525be3d9","st":[58,1000,2],"unstructured":"no","targets":["method_input:judge#/methods/judge/args/additionalProperties"]},
"group#a7ac325890e5309a02c6e4b074c62c8a9e406d2a324fc812ea3ad8478b432884":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[40,960],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a7ac325890e5309a02c6e4b074c62c8a9e406d2a324fc812ea3ad8478b432884","st":[35,510,3],"unstructured":"unresolved","targets":["method_input:judge#/methods/judge/args/properties/questions"]},
"group#ab4246c001e1de99aa20d3d1c95fbe849c597d47dd7ab503499e5c6cac180b24":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[50,960],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab4246c001e1de99aa20d3d1c95fbe849c597d47dd7ab503499e5c6cac180b24","st":[59,1000,2],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/questions/additionalProperties"]},
"group#8088e30ab9231fd043811cb85c71ea684ab4ab7dc44e43863d422206f9213a95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"arbitrary_content","ip":[140,870],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8088e30ab9231fd043811cb85c71ea684ab4ab7dc44e43863d422206f9213a95","st":[35,600,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/state"]},
"group#654b53ec75f7a578e00795be97ae8e263a1c23c024025cbc46fe4a4acb53836b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"arbitrary_content","ip":[80,920],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"654b53ec75f7a578e00795be97ae8e263a1c23c024025cbc46fe4a4acb53836b","st":[6,720,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/state/additionalProperties"]},
"group#a879ca991cee8f4bb89b35bd4b1f8add716c9b10ffad8ffbdf2014154b5d76c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[30,970],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a879ca991cee8f4bb89b35bd4b1f8add716c9b10ffad8ffbdf2014154b5d76c8","st":[65,1000,2],"unstructured":"yes","targets":["method_result:judge#/methods/judge/returns"]},
"group#05ae658ee3d2a492ffc2f540a30919cd1fda3d1b4cc78ec8f5cf17612c7fe4e3":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_30","chunk_sha256":"45ae2d71bf96df26252eff00fa70f27bbc686716cdd6406b7651f91bb0880c63","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"05ae658ee3d2a492ffc2f540a30919cd1fda3d1b4cc78ec8f5cf17612c7fe4e3","st":[58,1000,2],"unstructured":"no","targets":["method_result:judge#/methods/judge/returns/additionalProperties"]},
"group#3ca9fe9c0cea472902510fa0b65fef95de7bd8a1348a6a277b227d7eb98784b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ca9fe9c0cea472902510fa0b65fef95de7bd8a1348a6a277b227d7eb98784b7","st":[35,840,3],"unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/answers"]},
"group#c0106a919cc882cf81e961fa89154ea72ba0fa5dda19229693bb7f2c088b2a32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[30,970],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0106a919cc882cf81e961fa89154ea72ba0fa5dda19229693bb7f2c088b2a32","st":[35,340,3],"unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/answers/additionalProperties"]},
"group#12d100210837d653b8a04f31326c612877c6d040203f7d72e41909abbdf3b990":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[40,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12d100210837d653b8a04f31326c612877c6d040203f7d72e41909abbdf3b990","st":[66,400,3],"unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/model"]}
}"####,
    }
}
// End source-owned Jev field context.
