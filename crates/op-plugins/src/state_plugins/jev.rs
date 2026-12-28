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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cd45edd9b52bfbab0cd398c9222845c74670bdfebf475db32852e11da8f60e2","st":[19,800,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ #[serde(rename = "type")]
    #[schemars(length(min = 1))]
    pub kind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71865c04ccbbbd58e54da80498fbc9698504153bb2789012a9c2342a5bee4c33","st":[66,600,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[schemars(length(min = 1))]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcef39bce187536051efa11bcade62adaa98b02dbe14a49ed60889277915a592","st":[19,700,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ #[serde(rename = "type")]
    pub kind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebf1b6ae86f1324b25df4db08d3bc12e17431e9ddffa47c23197fa4cf3a821db","st":[37,750,3],"unstructured":"unresolved","semantic_type_hint":"media_type"} */ pub format: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ff75aa8d550c6cdfb882f3ce6c8092d899e8a90b3c5e6f713e40db02decbb0f0","st":[0,850,3],"unstructured":"yes","semantic_type_hint":"binary_data"} */ #[schemars(length(min = 4, max = 120000))]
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
"group#6cd45edd9b52bfbab0cd398c9222845c74670bdfebf475db32852e11da8f60e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cd45edd9b52bfbab0cd398c9222845c74670bdfebf475db32852e11da8f60e2","st":[19,800,3],"unstructured":"no","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/type"]},
"group#71865c04ccbbbd58e54da80498fbc9698504153bb2789012a9c2342a5bee4c33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71865c04ccbbbd58e54da80498fbc9698504153bb2789012a9c2342a5bee4c33","st":[66,600,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/instructions"]},
"group#fcef39bce187536051efa11bcade62adaa98b02dbe14a49ed60889277915a592":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcef39bce187536051efa11bcade62adaa98b02dbe14a49ed60889277915a592","st":[19,700,3],"unstructured":"unresolved","targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage/properties/type"]},
"group#ebf1b6ae86f1324b25df4db08d3bc12e17431e9ddffa47c23197fa4cf3a821db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebf1b6ae86f1324b25df4db08d3bc12e17431e9ddffa47c23197fa4cf3a821db","st":[37,750,3],"unstructured":"unresolved","targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage/properties/format"]},
"group#ff75aa8d550c6cdfb882f3ce6c8092d899e8a90b3c5e6f713e40db02decbb0f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ff75aa8d550c6cdfb882f3ce6c8092d899e8a90b3c5e6f713e40db02decbb0f0","st":[0,850,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage/properties/data_base64"]},
"group#e05d71a7c6bef5b9ce541f1a459bab341096c36a8305a3a2ecf37ced05b4a4b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[80,930],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e05d71a7c6bef5b9ce541f1a459bab341096c36a8305a3a2ecf37ced05b4a4b8","st":[0,680,3],"unstructured":"yes","targets":["state#/fields/binary"]},
"group#e800b205c754f08f1b5ce3126b35be781d15a0bb35873d497a8e79521d1f3427":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_45dd0d3054f2d37f02d96b36_structured-v3_3","chunk_sha256":"ca730eca64afb724e8b6d9a9353384e8a35fecc45065a1bdb266cc8bc6b08b3b","source_sha256":"f497baad251d5b629c5153960ab53c92b796859bd0ab142264177109ceaf6a3e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/predicates/oscal-package/v1.md","version_id":"ver_45dd0d3054f2d37f02d96b36"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":330,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"e800b205c754f08f1b5ce3126b35be781d15a0bb35873d497a8e79521d1f3427","st":[26,1000,3],"unstructured":"yes","targets":["state#/fields/binary_sha256"]},
"group#1b6659930c6a1c980b10423c618c366813fb6515b876c1dc0ad7bec1f8390c5a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"code_schema","ip":[180,840],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b6659930c6a1c980b10423c618c366813fb6515b876c1dc0ad7bec1f8390c5a","st":[65,690,3],"unstructured":"yes","targets":["state#/fields/surface"]},
"group#1e4ff87237e9ba6454512fe8ba7828bed990e39de018a5a92b17583e2208d0fb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1e4ff87237e9ba6454512fe8ba7828bed990e39de018a5a92b17583e2208d0fb","st":[65,1000,2],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args"]},
"group#93114472b534878e01d264f96fd4f71f1a959e57235346051529b434f189aef2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"93114472b534878e01d264f96fd4f71f1a959e57235346051529b434f189aef2","st":[65,800,3],"unstructured":"no","targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage"]},
"group#1c6f8338b2f5825167b2831eb001880c451d35310f8938a270da27f6a95a2abe":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1c6f8338b2f5825167b2831eb001880c451d35310f8938a270da27f6a95a2abe","st":[58,1000,2],"unstructured":"no","targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage/additionalProperties"]},
"group#43e1ce36aa387e22b0a938ce291cf6bc499372fe81e38e8ff9149a21f00962d0":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"43e1ce36aa387e22b0a938ce291cf6bc499372fe81e38e8ff9149a21f00962d0","st":[65,800,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion"]},
"group#eec4f58cff517984ab259f0bbe94f473f09a9708c5043a5894ee3b7bcacbffde":{"direct_pii":"unresolved","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"other","source_fingerprint":"eec4f58cff517984ab259f0bbe94f473f09a9708c5043a5894ee3b7bcacbffde","st":[70,950,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/additionalProperties"]},
"group#fc441ef9e97601103ace5209dd540dd3e704359ab9e5b6e716249f99ecea0100":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"other","source_fingerprint":"fc441ef9e97601103ace5209dd540dd3e704359ab9e5b6e716249f99ecea0100","st":[58,1000,2],"unstructured":"no","targets":["method_input:judge#/methods/judge/args/additionalProperties"]},
"group#8bf930e2cf4ea806e9ca4164897b738d584e3c9d5ea59bcc58835a796e7a8863":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8bf930e2cf4ea806e9ca4164897b738d584e3c9d5ea59bcc58835a796e7a8863","st":[35,650,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/assets"]},
"group#0dc13a79d273c5e6077ffc13c7686a756e0e886a913c783af80225025cef4b68":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0dc13a79d273c5e6077ffc13c7686a756e0e886a913c783af80225025cef4b68","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:judge#/methods/judge/args/properties/assets/additionalProperties"]},
"group#7fed312e6d4294b4cff82f7cfb466f270b0802e3e30bcf4b473cb69c682ce3a1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7fed312e6d4294b4cff82f7cfb466f270b0802e3e30bcf4b473cb69c682ce3a1","st":[35,700,3],"unstructured":"unresolved","targets":["method_input:judge#/methods/judge/args/properties/questions"]},
"group#d7299affa38ec9eeba4b31cd0f746ed3ad18dcfde138802c38fd1b15f446d024":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"d7299affa38ec9eeba4b31cd0f746ed3ad18dcfde138802c38fd1b15f446d024","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:judge#/methods/judge/args/properties/questions/additionalProperties"]},
"group#cd392dc6fd05172a41d155aef9a8d4ea2b594e4f168da0958ec3ecd28e67d142":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd392dc6fd05172a41d155aef9a8d4ea2b594e4f168da0958ec3ecd28e67d142","st":[35,650,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/state"]},
"group#4608024e135c9325dfe9e09a213327a662cae1f05ade35ebc4a06ea8243129e6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4608024e135c9325dfe9e09a213327a662cae1f05ade35ebc4a06ea8243129e6","st":[70,950,3],"unstructured":"yes","targets":["method_input:judge#/methods/judge/args/properties/state/additionalProperties"]},
"group#4a9b7bde97eaac37543df26e5d3714e9db96e9b8db2ea6a9e7b887cec93803b9":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"4a9b7bde97eaac37543df26e5d3714e9db96e9b8db2ea6a9e7b887cec93803b9","st":[65,1000,2],"unstructured":"yes","targets":["method_result:judge#/methods/judge/returns"]},
"group#34d9e9a417f453ea3ecb155b02eb3b201388eb8c5574dafddf7f53b632c9112f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"34d9e9a417f453ea3ecb155b02eb3b201388eb8c5574dafddf7f53b632c9112f","st":[58,1000,2],"unstructured":"no","targets":["method_result:judge#/methods/judge/returns/additionalProperties"]},
"group#1c1a37f4214b91fea28b2ceede8e27242c0c79e1eec2980bc66ff41e721cf1c2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1c1a37f4214b91fea28b2ceede8e27242c0c79e1eec2980bc66ff41e721cf1c2","st":[35,750,3],"unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/answers"]},
"group#48e99fc39f9ddf89d92844e7b7f528fa8800ed5def9b81283a5da44d27a4a205":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48e99fc39f9ddf89d92844e7b7f528fa8800ed5def9b81283a5da44d27a4a205","st":[70,950,3],"unstructured":"yes","targets":["method_result:judge#/methods/judge/returns/properties/answers/additionalProperties"]},
"group#fc78d76324a85b22bfba55d673be6bfebb1b9139ad9f9793e8228ac57993f402":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc78d76324a85b22bfba55d673be6bfebb1b9139ad9f9793e8228ac57993f402","st":[24,600,3],"unstructured":"no","targets":["method_result:judge#/methods/judge/returns/properties/model"]}
}"####,
    }
}
// End source-owned Jev field context.
