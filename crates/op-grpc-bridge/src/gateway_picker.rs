//! ZeroClaw's catalog supplies the choices. Native bindings are private:
//! only the caller's agent reference can change, never provider configuration.

use std::collections::{HashMap, hash_map::Entry};
use std::sync::Arc;

use op_plugins::state_plugins::project::ChatMode;
use op_plugins::state_plugins::threetched::{
    self, PICKER_MODELS, PICKER_OPTIONS, PICKER_SELECT, PICKER_SELECTION, PLUGIN_NAME,
    PickerModeInput, PickerModelsInput, PickerOptionsInput, PickerSelectInput,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::chat_mode_policy::{SessionKind, mode_label};
use crate::gateway_chat::{catalog_models, catalog_providers, read_config_document};
use crate::runtime::{BackendContext, Runtime, RuntimeError, VerifiedCaller, subsidiary};
use crate::runtime_workspace::project;

pub(super) async fn read(
    ctx: &BackendContext<'_>,
    method: &str,
    args: &Value,
) -> Result<Value, RuntimeError> {
    let decode = |e: serde_json::Error| RuntimeError::before_effect(e.into());
    match method {
        PICKER_OPTIONS => {
            PickerOptionsInput::deserialize(args).map_err(decode)?;
            let (modes, _) = project::allowed_modes(ctx).await.map_err(RuntimeError::before_effect)?;
            let kind = project::session_kind(ctx).await.map_err(RuntimeError::before_effect)?;
            let providers = catalog_providers().await.map_err(RuntimeError::before_effect)?;
            let providers: Vec<_> = providers.into_iter().map(|provider| {
                json!({ "ref": provider.name, "label": provider.display_name })
            }).collect();
            let modes: Vec<_> = modes.into_iter().map(|mode| {
                json!({ "id": mode, "label": mode_label(mode, kind) })
            }).collect();
            Ok(json!({ "modes": modes, "providers": providers }))
        }
        PICKER_MODELS => {
            let PickerModelsInput { mode, provider } = PickerModelsInput::deserialize(args).map_err(decode)?;
            let alias = own_alias(ctx, mode).await?;
            let document = read_config_document().await.map_err(RuntimeError::before_effect)?;
            let current = binding(&document, &alias)?;
            let offers = model_offers(&document, current, &provider).await?;
            let models: Vec<_> = offers.into_iter().map(|(id, route)| {
                json!({ "id": id, "available": route.is_some() })
            }).collect();
            Ok(json!({ "mode": mode, "provider": provider, "models": models }))
        }
        PICKER_SELECTION => {
            let PickerModeInput { mode } = PickerModeInput::deserialize(args).map_err(decode)?;
            let alias = own_alias(ctx, mode).await?;
            let document = read_config_document().await.map_err(RuntimeError::before_effect)?;
            let (provider, model) = current_selection(&document, &alias)?;
            Ok(json!({ "mode": mode, "provider": provider, "model": model }))
        }
        _ => Err(RuntimeError::unsupported("unknown picker read")),
    }
}

pub(super) async fn select(
    ctx: &BackendContext<'_>,
    args: &Value,
    operation: Arc<tokio::sync::MutexGuard<'static, ()>>,
) -> Result<Value, RuntimeError> {
    let PickerSelectInput { mode, provider, model } = PickerSelectInput::deserialize(args)
        .map_err(|error| RuntimeError::before_effect(error.into()))?;
    let alias = own_alias(ctx, mode).await?;
    let document = read_config_document().await.map_err(RuntimeError::before_effect)?;
    let current = binding(&document, &alias)?;
    let target = model_offers(&document, current, &provider).await?
        .into_iter()
        .find(|(id, _)| id == &model)
        .and_then(|(_, reference)| reference)
        .ok_or_else(|| RuntimeError::denied("model has no unambiguous admitted ZeroClaw binding"))?;
    if current == target {
        return Ok(json!({ "mode": mode, "provider": provider, "model": model }));
    }
    drop(document);
    ctx.runtime.authorize_nested(ctx.caller, PLUGIN_NAME, PICKER_SELECT).await?;
    // Cancellation of this future cannot let another change overlap the PUT.
    let (alias, target) = tokio::task::spawn_blocking(move || {
        let _guard = operation;
        threetched::put_agent_model_provider(&alias, &target)?;
        Ok::<_, anyhow::Error>((alias, target))
    })
    .await
    .map_err(|error| RuntimeError::unknown(error.into()))?
    .map_err(RuntimeError::unknown)?;
    let confirmed = read_config_document().await.map_err(RuntimeError::unknown)?;
    if binding(&confirmed, &alias).ok() != Some(target.as_str())
        || offered_model(&confirmed, &target) != Some(model.as_str())
    {
        return Err(RuntimeError::unknown(anyhow::anyhow!("picker change not confirmed")));
    }
    Ok(json!({ "mode": mode, "provider": provider, "model": model }))
}

async fn own_alias(ctx: &BackendContext<'_>, mode: ChatMode) -> Result<String, RuntimeError> {
    let (allowed, _) = project::allowed_modes(ctx).await.map_err(RuntimeError::before_effect)?;
    if !allowed.contains(&mode) {
        return Err(RuntimeError::denied("chat mode is not admitted for this identity"));
    }
    if mode == ChatMode::UiRender {
        let scope = subsidiary::resolve(ctx).await?;
        return render_alias(ctx.runtime, ctx.caller, scope).await;
    }
    let alias = super::chat_agent_alias(ctx, mode).await.map_err(RuntimeError::before_effect)?;
    let kind = project::session_kind(ctx).await.map_err(RuntimeError::before_effect)?;
    let subsidiary = super::subsidiary_agent_alias(ctx).await.map_err(RuntimeError::before_effect)?;
    // A chat route can fall back to a shared agent. That is not ownership.
    let owned = match (kind, subsidiary) {
        (SessionKind::Subsidiary, Some(own)) => alias == own,
        (SessionKind::ControlPlaneChatbot, None) => alias == "control_plane",
        (SessionKind::Identity, None) => matches!(
            alias.as_str(),
            "dashboard" | "control_plane" | "accountability"
        ),
        _ => false,
    };
    if !owned {
        return Err(RuntimeError::denied("no own picker agent for this mode"));
    }
    Ok(alias)
}

// A native subsidiary binding and the session's parent label must agree.
// The dedicated host agent additionally requires the bound human owner.
enum RenderTarget {
    BoundOwner,
    Subsidiary(uuid::Uuid),
}

fn render_target(kind: SessionKind, native: Option<&str>) -> Result<RenderTarget, RuntimeError> {
    match (kind, native) {
        (SessionKind::Identity, None) => Ok(RenderTarget::BoundOwner),
        (SessionKind::Subsidiary, Some(id)) => uuid::Uuid::parse_str(id)
            .map(RenderTarget::Subsidiary)
            .map_err(|_| RuntimeError::denied("invalid subsidiary native UUID")),
        _ => Err(RuntimeError::denied("no own render agent for this identity")),
    }
}

async fn render_alias(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    scope: Option<subsidiary::Scope>,
) -> Result<String, RuntimeError> {
    let store = runtime.identity_store().clone();
    let session = caller.session_id.clone();
    let (kind, _) = tokio::task::spawn_blocking(move || {
        crate::chat_mode_policy::session_identity(&store, &session)
    })
    .await
    .map_err(RuntimeError::from)?
    .map_err(RuntimeError::before_effect)?;
    match render_target(kind, scope.as_ref().map(subsidiary::Scope::native_uuid))? {
        RenderTarget::BoundOwner => {
            runtime.require_chatbot_owner(caller).await?;
            Ok("ui_render".into())
        }
        RenderTarget::Subsidiary(id) => Ok(format!("subsidiary_{}", id.simple())),
    }
}

/// The picker checks the binding in its own config snapshot. A turn must
/// check it again: the gateway's alias lookup alone accepts disabled agents.
pub(super) async fn render_chat_alias(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    scope: Option<subsidiary::Scope>,
) -> anyhow::Result<String> {
    let alias = render_alias(runtime, caller, scope).await?;
    let document = read_config_document().await?;
    binding(&document, &alias)?;
    Ok(alias)
}

fn binding<'a>(document: &'a Value, alias: &str) -> Result<&'a str, RuntimeError> {
    document["agents"].get(alias)
        .filter(|agent| agent["enabled"].as_bool() == Some(true))
        .and_then(|agent| agent["model_provider"].as_str())
        .ok_or_else(|| RuntimeError::unsupported_before_effect("picker agent unavailable"))
}

// Only the owned agent's current pair is readable without offer eligibility:
// a lost credential must not prevent switching to a working profile.
fn current_selection<'a>(document: &'a Value, alias: &str) -> Result<(&'a str, &'a str), RuntimeError> {
    let provider = binding(document, alias)?;
    if provider.is_empty() {
        return Ok(("", ""));
    }
    let (family, model) = configured_profile(document, provider)
        .and_then(|(family, profile)| Some((family, model_id(profile)?)))
        .ok_or_else(|| RuntimeError::unsupported_before_effect("configured picker profile unavailable"))?;
    Ok((family, model))
}

fn configured_profile<'a>(document: &'a Value, reference: &'a str) -> Option<(&'a str, &'a Value)> {
    let (family, alias) = threetched::picker_profile_ref(reference)?;
    Some((family, document["providers"]["models"].get(family)?.get(alias)?))
}

fn offered_model<'a>(document: &'a Value, reference: &'a str) -> Option<&'a str> {
    let (family, profile) = configured_profile(document, reference)?;
    eligible_model(family, profile)
}

// A model can have several bindings with different credentials. Preserve an
// already selected one, but never choose a credential by iteration order.
fn model_bindings<'a>(
    document: &'a Value,
    current: &str,
    family: &str,
) -> HashMap<&'a str, Option<String>> {
    let mut routes: HashMap<&str, Option<String>> = HashMap::new();
    let Some(aliases) = document["providers"]["models"][family].as_object() else {
        return routes;
    };
    for (name, profile) in aliases {
        let Some(model) = eligible_model(family, profile) else { continue };
        let reference = format!("{family}.{name}");
        if threetched::picker_profile_ref(&reference).is_none() {
            continue;
        }
        match routes.entry(model) {
            Entry::Vacant(slot) => { slot.insert(Some(reference)); }
            Entry::Occupied(mut slot) if reference == current => { slot.insert(Some(reference)); }
            Entry::Occupied(mut slot) if slot.get().as_deref() != Some(current) => { slot.insert(None); }
            Entry::Occupied(_) => {}
        }
    }
    routes
}

async fn model_offers(
    document: &Value,
    current: &str,
    family: &str,
) -> Result<Vec<(String, Option<String>)>, RuntimeError> {
    let provider = catalog_providers().await.map_err(RuntimeError::before_effect)?
        .into_iter().find(|entry| entry.name == family)
        .ok_or_else(|| RuntimeError::denied("unknown ZeroClaw provider"))?;
    let mut routes = model_bindings(document, current, family);
    // The pinned gateway's find_by_name resolves a dotted selector to the
    // configured endpoint. A bare selector may instead match an alias in ANY
    // family. Never let a user-supplied alias choose an endpoint.
    let connection = routes.values().flatten()
        .find(|route| routes.len() == 1 || route.as_str() == current);
    let selector = if let Some(reference) = connection {
        reference.as_str()
    } else {
        let collision = document["providers"]["models"].as_object()
            .is_some_and(|families| families.values().any(|aliases| aliases.get(family).is_some()));
        if provider.local || family == "custom" || collision {
            return Err(RuntimeError::unsupported_before_effect(
                "this provider requires an unambiguous configured connection",
            ));
        }
        family
    };
    let mut ids = catalog_models(selector).await.map_err(RuntimeError::before_effect)?;
    // ZeroClaw sorts by chat rank and ID. Collapse repeated IDs without
    // changing its order or presenting the same model twice.
    ids.dedup();
    ids.into_iter().map(|id| {
        if id.is_empty() || id.trim() != id || id.chars().any(char::is_control) {
            return Err(RuntimeError::unsupported_before_effect("invalid ZeroClaw model ID"));
        }
        let route = routes.remove(id.as_str()).flatten();
        Ok((id, route))
    }).collect()
}

// GET /api/config serializes the masked native configuration directly. Its
// SecretField mask denotes a populated value, not proof of external OAuth.
fn eligible_model<'a>(family: &str, profile: &'a Value) -> Option<&'a str> {
    const MASKED: &str = "***MASKED***";
    if profile["api_key"].as_str() != Some(MASKED)
        || profile.get("enabled").is_some_and(|v| v.as_bool() != Some(true))
        || profile.get("credential").is_some_and(|v| v.as_str() != Some("key"))
        || profile.get("requires_openai_auth").is_some_and(|v| v.as_bool() != Some(false))
        || profile.get("auth_mode").is_some_and(|v| v.as_str() != Some("api_key"))
    {
        return None;
    }
    let opencode = match profile.get("uri") {
        Some(value) => {
            let url = reqwest::Url::parse(value.as_str()?).ok()?;
            if !matches!(url.scheme(), "http" | "https") { return None; }
            // HTTP(S) URL parsing already normalizes DNS names to lowercase.
            let host = url.host_str()?.trim_end_matches('.');
            family == "opencode" || host == "opencode.ai" || host.ends_with(".opencode.ai")
        }
        None if family == "custom" => return None,
        None => family == "opencode",
    };
    if opencode {
        // These native factories forward extra_headers. In particular the
        // Anthropic factory cannot send the required OpenCode session tag.
        let forwards = matches!(family, "opencode" | "custom")
            || (family == "openai" && profile["wire_api"] == "responses");
        if !forwards
            || profile.get("kind").is_some_and(|kind| kind.as_str() != Some(family))
            || !profile["extra_headers"].as_object()?.iter().any(|(key, value)| {
                key.eq_ignore_ascii_case("x-opencode-session") && value.as_str() == Some(MASKED)
            })
        {
            return None;
        }
    }
    model_id(profile)
}

fn model_id(profile: &Value) -> Option<&str> {
    profile["model"].as_str().filter(|model| {
        !model.is_empty() && *model == model.trim() && !model.chars().any(char::is_control)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_never_substitutes_a_host_agent_for_a_subsidiary_or_service() {
        let native = "08141551-cf01-4eff-94d1-95794928cb83";
        assert!(render_target(SessionKind::Subsidiary, None).is_err());
        assert!(render_target(SessionKind::Subsidiary, Some("ui_render")).is_err());
        assert!(render_target(SessionKind::Identity, Some(native)).is_err());
        assert!(render_target(SessionKind::ControlPlaneChatbot, None).is_err());
        assert!(matches!(
            render_target(SessionKind::Subsidiary, Some(native)),
            Ok(RenderTarget::Subsidiary(id)) if id.to_string() == native
        ));
    }

    #[test]
    fn opencode_subdomains_require_a_forwarded_session_header() {
        let mut profile = json!({
            "uri": "https://API.OpenCode.AI./v1",
            "model": "chat",
            "api_key": "***MASKED***"
        });
        assert_eq!(eligible_model("custom", &profile), None);
        profile["extra_headers"] = json!({"X-OpenCode-Session": "***MASKED***"});
        assert_eq!(eligible_model("custom", &profile), Some("chat"));
        assert_eq!(eligible_model("anthropic", &profile), None);

        profile["uri"] = json!("https://notopencode.ai/v1");
        assert_eq!(eligible_model("anthropic", &profile), Some("chat"));
    }

    #[test]
    fn duplicate_model_bindings_keep_only_an_already_owned_choice() {
        let document = json!({"providers": {"models": {"example": {
            "accountability": {"model": "same", "api_key": "***MASKED***"},
            "dashboard": {"model": "same", "api_key": "***MASKED***"},
            "other": {"model": "different", "api_key": "***MASKED***"}
        }}}});
        for current in ["example.accountability", "example.dashboard"] {
            let routes = model_bindings(&document, current, "example");
            assert_eq!(routes["same"].as_deref(), Some(current));
            assert_eq!(routes["different"].as_deref(), Some("example.other"));
        }
        assert!(model_bindings(&document, "example.other", "example")["same"].is_none());
    }

    #[test]
    fn keyless_current_profile_is_readable_but_not_selectable() {
        let mut document = json!({
            "agents": {"dashboard": {"enabled": true, "model_provider": "openai.old"}},
            "providers": {"models": {"openai": {
                "old": {"model": "old-model"},
                "new": {"model": "new-model", "api_key": "***MASKED***"}
            }}}
        });
        assert_eq!(current_selection(&document, "dashboard").ok(), Some(("openai", "old-model")));
        assert_eq!(offered_model(&document, "openai.old"), None);
        assert_eq!(offered_model(&document, "openai.new"), Some("new-model"));

        document["agents"]["dashboard"]["enabled"] = json!(false);
        assert!(current_selection(&document, "dashboard").is_err());
    }
}
