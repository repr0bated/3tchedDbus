//! Chat picker (`threetched.Picker*`): ZeroClaw's own picker data, passed
//! through. The provider list is ZeroClaw's configured provider profiles; a
//! provider's models are ZeroClaw's live catalog for it
//! (`/api/config/catalog/models`), as ZeroClaw's dashboard shows them.
//! Selecting is ZeroClaw's two config writes: the profile's `model` and the
//! mode's agent's `model_provider`.

use op_plugins::state_plugins::project::ChatMode;
use op_plugins::state_plugins::threetched::{
    self, PICKER_OPTIONS, PICKER_SELECT, PICKER_SELECTION, PickerModeInput, PickerOptionsInput,
    PickerSelectInput,
};
use serde_json::{Value, json};

use crate::runtime::{BackendContext, RuntimeError};

pub(crate) fn is_picker(method: &str) -> bool {
    matches!(method, PICKER_OPTIONS | PICKER_SELECTION | PICKER_SELECT)
}

pub(crate) async fn call(
    ctx: &BackendContext<'_>,
    method: &str,
    args: &Value,
) -> Result<Value, RuntimeError> {
    let decode = |error: serde_json::Error| RuntimeError::before_effect(error.into());
    match method {
        PICKER_OPTIONS => {
            serde_json::from_value::<PickerOptionsInput>(args.clone()).map_err(decode)?;
            options(ctx).await
        }
        PICKER_SELECTION => {
            let input: PickerModeInput = serde_json::from_value(args.clone()).map_err(decode)?;
            selection(ctx, input.mode).await
        }
        PICKER_SELECT => {
            let input: PickerSelectInput = serde_json::from_value(args.clone()).map_err(decode)?;
            select(ctx, input).await
        }
        _ => Err(RuntimeError::unsupported(format!(
            "unknown picker method {method}"
        ))),
    }
}

async fn options(ctx: &BackendContext<'_>) -> Result<Value, RuntimeError> {
    let (modes, _) = crate::runtime_workspace::project::allowed_modes(ctx)
        .await
        .map_err(RuntimeError::before_effect)?;
    let document = config_document().await?;
    let references = profiles(&document);
    let catalogs = futures::future::join_all(
        references
            .iter()
            .map(|reference| crate::gateway_chat::read_model_catalog(reference)),
    )
    .await;
    let providers: Vec<Value> = references
        .iter()
        .zip(catalogs)
        .map(|(reference, catalog)| {
            // ZeroClaw's dashboard falls back to the configured model when the
            // catalog is unavailable; so does this list.
            let mut models = catalog.unwrap_or_default();
            if let Some(model) = profile_model(&document, reference)
                && !models.contains(&model)
            {
                models.insert(0, model);
            }
            json!({ "ref": reference, "label": reference, "models": models })
        })
        .collect();
    Ok(json!({
        "modes": modes.into_iter().map(|mode| json!({
            "id": mode_id(mode),
            "label": mode_label(mode),
        })).collect::<Vec<_>>(),
        "providers": providers,
    }))
}

async fn selection(ctx: &BackendContext<'_>, mode: ChatMode) -> Result<Value, RuntimeError> {
    let alias = own_alias(ctx, mode).await?;
    let document = config_document().await?;
    let provider = bound_profile(&document, &alias);
    Ok(json!({
        "mode": mode_id(mode),
        "model": profile_model(&document, &provider).unwrap_or_default(),
        "provider": provider,
    }))
}

async fn select(ctx: &BackendContext<'_>, input: PickerSelectInput) -> Result<Value, RuntimeError> {
    let alias = own_alias(ctx, input.mode).await?;
    let document = config_document().await?;
    if !profiles(&document).contains(&input.provider) {
        return Err(RuntimeError::denied(
            "provider is not a ZeroClaw provider profile",
        ));
    }
    let model_changes =
        profile_model(&document, &input.provider).as_deref() != Some(input.model.as_str());
    // A subsidiary changes only its own agent, and only a model no other agent uses.
    if crate::runtime_chat::subsidiary_agent_alias(ctx)
        .await
        .map_err(RuntimeError::before_effect)?
        .is_some()
        && (OWNER_AGENTS.contains(&alias.as_str())
            || (model_changes && other_agents_on(&document, &input.provider, &alias)))
    {
        return Err(RuntimeError::denied("the owner sets this model"));
    }
    if model_changes {
        let (profile, model) = (input.provider.clone(), input.model.clone());
        write(move || threetched::put_profile_model(&profile, &model)).await?;
    }
    if bound_profile(&document, &alias) != input.provider {
        let (agent, profile) = (alias, input.provider.clone());
        write(move || threetched::put_agent_model_provider(&agent, &profile)).await?;
    }
    selection(ctx, input.mode).await
}

const OWNER_AGENTS: &[&str] = &["dashboard", "accountability", "control_plane", "ui_render"];

async fn write<F>(f: F) -> Result<(), RuntimeError>
where
    F: FnOnce() -> anyhow::Result<String> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|error| RuntimeError::unknown(error.into()))?
        .map(|_| ())
        .map_err(RuntimeError::unknown)
}

async fn own_alias(ctx: &BackendContext<'_>, mode: ChatMode) -> Result<String, RuntimeError> {
    let (allowed, _) = crate::runtime_workspace::project::allowed_modes(ctx)
        .await
        .map_err(RuntimeError::before_effect)?;
    if !allowed.contains(&mode) {
        return Err(RuntimeError::denied(
            "chat mode is not admitted for this identity",
        ));
    }
    crate::runtime_chat::chat_agent_alias(ctx, mode)
        .await
        .map_err(RuntimeError::before_effect)
}

async fn config_document() -> Result<Value, RuntimeError> {
    crate::gateway_chat::read_config_document()
        .await
        .map_err(RuntimeError::before_effect)
}

/// ZeroClaw's configured provider profiles, `<family>.<alias>`.
fn profiles(document: &Value) -> Vec<String> {
    let mut references: Vec<String> = document
        .pointer("/providers/models")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(family, aliases)| aliases.as_object().map(|aliases| (family, aliases)))
        .flat_map(|(family, aliases)| aliases.keys().map(move |alias| format!("{family}.{alias}")))
        .collect();
    references.sort();
    references
}

fn profile_model(document: &Value, reference: &str) -> Option<String> {
    let (family, alias) = reference.split_once('.')?;
    document
        .pointer(&format!("/providers/models/{family}/{alias}/model"))
        .and_then(text)
        .filter(|model| !model.is_empty())
}

fn bound_profile(document: &Value, alias: &str) -> String {
    document
        .pointer(&format!("/agents/{alias}/model_provider"))
        .and_then(text)
        .unwrap_or_default()
}

fn other_agents_on(document: &Value, reference: &str, alias: &str) -> bool {
    document
        .get("agents")
        .and_then(Value::as_object)
        .is_some_and(|agents| {
            agents.iter().any(|(other, agent)| {
                other != alias
                    && agent.get("model_provider").and_then(text).as_deref() == Some(reference)
            })
        })
}

/// A config leaf, plain or wrapped as `{"value": ...}`.
fn text(value: &Value) -> Option<String> {
    value
        .as_str()
        .or_else(|| value.get("value").and_then(Value::as_str))
        .map(str::to_owned)
}

fn mode_id(mode: ChatMode) -> String {
    serde_json::to_value(mode)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn mode_label(mode: ChatMode) -> &'static str {
    match mode {
        ChatMode::Personal => "Personal",
        ChatMode::Project => "Project",
        ChatMode::ControlPlane => "Control plane",
        ChatMode::Accountability => "Accountability",
        ChatMode::NotebookLm => "NotebookLM",
        ChatMode::UiRender => "UI render",
    }
}
