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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4082bbf42db38bcb63774e4d21fc5a89db651b7b0c1f806934d73918255daa9f","unstructured":"yes"} */ #[serde(rename = "type")]
    #[schemars(length(min = 1))]
    pub kind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"workflow_operation","ip":[60,950],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3200d3a46b1fc8b7e62b2107814450e5752cf891f7f9e85244b1be3686ab8be4","unstructured":"yes"} */ #[schemars(length(min = 1))]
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
"group#4082bbf42db38bcb63774e4d21fc5a89db651b7b0c1f806934d73918255daa9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4082bbf42db38bcb63774e4d21fc5a89db651b7b0c1f806934d73918255daa9f","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/type"]},
"group#3200d3a46b1fc8b7e62b2107814450e5752cf891f7f9e85244b1be3686ab8be4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"workflow_operation","ip":[60,950],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3200d3a46b1fc8b7e62b2107814450e5752cf891f7f9e85244b1be3686ab8be4","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/instructions"]},
"group#478bd31c9aa860c98866b8085346500329f39e517ad36cee0d351b7c1b26b726":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[80,930],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"478bd31c9aa860c98866b8085346500329f39e517ad36cee0d351b7c1b26b726","unstructured":"yes","targets":["state#/fields/binary"]},
"group#2977d01d87e705daca01ba6bf0aaabec5adc519c526617f659eb95c16d9ed40f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45dd0d3054f2d37f02d96b36_structured-v3_3","chunk_sha256":"ca730eca64afb724e8b6d9a9353384e8a35fecc45065a1bdb266cc8bc6b08b3b","source_sha256":"f497baad251d5b629c5153960ab53c92b796859bd0ab142264177109ceaf6a3e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-package/v1.md","version_id":"ver_45dd0d3054f2d37f02d96b36"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":330,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"2977d01d87e705daca01ba6bf0aaabec5adc519c526617f659eb95c16d9ed40f","unstructured":"yes","targets":["state#/fields/binary_sha256"]},
"group#1058421cded304b113c35990a968595734102fca76937a92fd8ae759c783eb50":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"code_schema","ip":[180,840],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1058421cded304b113c35990a968595734102fca76937a92fd8ae759c783eb50","unstructured":"yes","targets":["state#/fields/surface"]},
"group#8a4efd9cba1f158cf80e20670cb80fdd8077c800a977df8781240c1c067c6d17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[230,780],"pii":[410,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a4efd9cba1f158cf80e20670cb80fdd8077c800a977df8781240c1c067c6d17","unstructured":"yes","targets":["method_input:judge#/methods/judge/args"]},
"group#b607a9eae82e8a20f5d38664e069bb4998391e8fabebc34485f603fde84179bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[80,930],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b607a9eae82e8a20f5d38664e069bb4998391e8fabebc34485f603fde84179bd","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion"]},
"group#f5cef661e20a8ba800eb018ff10cfa322e62a218c58bf17ee9d59ea768436630":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[80,930],"pii":[350,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5cef661e20a8ba800eb018ff10cfa322e62a218c58bf17ee9d59ea768436630","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/additionalProperties"]},
"group#8b60e5a786114ddebd9aa132e50a625ab7fd2d4df14e8f00b810bdc8a8607f16":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[40,960],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b60e5a786114ddebd9aa132e50a625ab7fd2d4df14e8f00b810bdc8a8607f16","unstructured":"no","targets":["method_input:judge#/methods/judge/args/additionalProperties"]},
"group#b89561e1f7879fb759f6519c9e0b9a58bcb40534002ce019439ed17283567b47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[40,960],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b89561e1f7879fb759f6519c9e0b9a58bcb40534002ce019439ed17283567b47","unstructured":"unresolved","targets":["method_input:judge#/methods/judge/args/properties/questions"]},
"group#f9c2a3c62f273d243121f20b2d16317e06c595933679f8b6f0ae4bb3437ec8ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[50,960],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9c2a3c62f273d243121f20b2d16317e06c595933679f8b6f0ae4bb3437ec8ba","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/questions/additionalProperties"]},
"group#fb763bee882f31538cd452fcd3b724718c2979dbe73173cbd2977be2b7ff0383":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"arbitrary_content","ip":[140,870],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb763bee882f31538cd452fcd3b724718c2979dbe73173cbd2977be2b7ff0383","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/state"]},
"group#9a2ded8d1c97b58032519b95e3ddf81a810689776774ffcc2603c1c699b561a5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"arbitrary_content","ip":[80,920],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a2ded8d1c97b58032519b95e3ddf81a810689776774ffcc2603c1c699b561a5","unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/state/additionalProperties"]},
"group#1de78591372234324474387550318c9f8b9acff36adb7d692450108e17ab2859":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[30,970],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1de78591372234324474387550318c9f8b9acff36adb7d692450108e17ab2859","unstructured":"yes","targets":["method_result:judge#/methods/judge/returns"]},
"group#52c2de151a5c1574b89592e22e1f0c38bc7e685b3fa06158aa53384f074680f0":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_30","chunk_sha256":"45ae2d71bf96df26252eff00fa70f27bbc686716cdd6406b7651f91bb0880c63","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"52c2de151a5c1574b89592e22e1f0c38bc7e685b3fa06158aa53384f074680f0","unstructured":"no","targets":["method_result:judge#/methods/judge/returns/additionalProperties"]},
"group#030cfd80e379e4604be8de67d0818c7916b9f2f474d9d2e17fa55278404e5f9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"030cfd80e379e4604be8de67d0818c7916b9f2f474d9d2e17fa55278404e5f9e","unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/answers"]},
"group#8e07a268b0ef4a8b09d0dbade76df16d80e251251000e52c82c54b691e5bdb0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[30,970],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e07a268b0ef4a8b09d0dbade76df16d80e251251000e52c82c54b691e5bdb0d","unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/answers/additionalProperties"]},
"group#ae6c4e887cc99d78b766b0f3fa28315227ecac674b5dad4e5e527da8606e4b8f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[40,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae6c4e887cc99d78b766b0f3fa28315227ecac674b5dad4e5e527da8606e4b8f","unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/model"]}
}"####,
    }
}
// End source-owned Jev field context.
