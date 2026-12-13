use anyhow::{Context, Result, anyhow};
use serde_json::Value;

pub const TARGET_PLUGIN_ID: &str = "chat_sdk";

#[derive(Debug, Clone, PartialEq)]
pub struct TargetPlan {
    pub plugin_id: &'static str,
    pub method: &'static str,
    pub required_capability: String,
    pub args: Value,
}

/// Resolve the target capability from the owning schema. No capability string
/// is copied into this compatibility module.
pub fn target_capability(target_method: &str) -> Result<String> {
    let schema = super::threetched::sealed_schema("chat_sdk")?;
    let declaration = schema.methods.get(target_method).ok_or_else(|| {
        anyhow!("chat_sdk schema does not declare target method '{target_method}'")
    })?;
    Ok(schema
        .resolve_method_capability(declaration)
        .capability()
        .to_string())
}

fn decode<T: serde::de::DeserializeOwned>(args: &Value, method: &str) -> Result<T> {
    serde_json::from_value(args.clone())
        .with_context(|| format!("invalid large_language_model.{method} arguments"))
}

/// Reject requests for the retired generation compatibility methods.
pub fn plan_method(method: &str, _args: &Value) -> Result<TargetPlan> {
    Err(anyhow!(
        "unknown large_language_model method: {method}; stream_generate is not a stored job"
    ))
}

/// Reject results for the retired generation compatibility methods.
pub fn complete_method(method: &str, _target_result: Value) -> Result<Value> {
    match method {
        other => Err(anyhow!("unknown large_language_model method: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stream_generate_rejects_missing_required_input() {
        assert!(plan_method("stream_generate", &serde_json::json!({})).is_err());
    }

    #[test]
    fn malformed_target_results_fail_closed() {
        assert!(complete_method("stream_generate", serde_json::json!({"accepted":true})).is_err());
    }
}
