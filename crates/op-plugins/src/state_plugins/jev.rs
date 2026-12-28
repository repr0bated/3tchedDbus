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
    #[serde(rename = "type")]
    #[schemars(length(min = 1))]
    pub kind: String,
    #[schemars(length(min = 1))]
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
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"d1513cb2e0f72f58c11ac004ce99fd828fce8668a741b6a274247201e57db724"}],"categories":["media_files_assets","networking_infrastructure_systems","enumerations_sets_choice","ai_search_analytics","identifiers_references"],"types":["image","enum","prompt","model_ref","digest"],"restricted_reasons":["recorded_content"],"labels":[
{"run":0,"secret":["no",90,"contents"],"personal":["no",100,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:judge#/methods/judge/args"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage/additionalProperties"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",50,"model"],"personal":["no",80,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage/properties/data_base64"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage/properties/format"]},
{"run":0,"category":2,"type":[1,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:judge#/methods/judge/args/$defs/JudgeImage/properties/type"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion"]},
{"run":0,"secret":["no",40,"model"],"personal":["no",70,"model"],"restricted":"unresolved","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/additionalProperties"]},
{"run":0,"category":3,"type":[2,810],"secret":["no",20,"model"],"personal":["no",50,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/instructions"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:judge#/methods/judge/args/$defs/JudgeQuestion/properties/type"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:judge#/methods/judge/args/additionalProperties"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:judge#/methods/judge/args/properties/assets"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:judge#/methods/judge/args/properties/assets/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:judge#/methods/judge/args/properties/questions"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:judge#/methods/judge/args/properties/questions/additionalProperties"]},
{"run":0,"secret":["unresolved",130,"contents"],"personal":["unresolved",180,"contents"],"restricted":"unresolved","targets":["method_input:judge#/methods/judge/args/properties/state"]},
{"run":0,"secret":["no",140,"panel"],"personal":["no",170,"panel"],"restricted":"unresolved","targets":["method_input:judge#/methods/judge/args/properties/state/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:judge#/methods/judge/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:judge#/methods/judge/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:judge#/methods/judge/returns/properties/answers"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"unresolved","targets":["method_result:judge#/methods/judge/returns/properties/answers/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:judge#/methods/judge/returns/properties/model"]},
{"run":0,"category":0,"secret":["no",270,"panel"],"personal":["no",60,"panel"],"restricted":"unresolved","targets":["state#/fields/binary"]},
{"run":0,"category":4,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/binary_sha256"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["state#/fields/surface"]}
]}"####,
    }
}
// End source-owned Jev field context.
