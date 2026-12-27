//! ZeroClaw's catalog supplies the choices. Native bindings are private:
//! only the caller's agent reference can change, never provider configuration.

use std::sync::Arc;

use op_plugins::state_plugins::project::ChatMode;
use op_plugins::state_plugins::threetched::{
    self, PICKER_MODELS, PICKER_OPTIONS, PICKER_SELECT, PICKER_SELECTION, PLUGIN_NAME,
    PickerModeInput, PickerModelsInput, PickerOptionsInput, PickerSelectInput,
};
use serde::Deserialize;
use serde_json::{Value, json};
use simd_json::prelude::{ValueAsContainer, ValueAsScalar, ValueObjectAccess};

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
            let grants = ctx.runtime.current_grants(ctx.caller).await?;
            let kind = project::session_kind(ctx).await.map_err(RuntimeError::before_effect)?;
            let can_select = ctx.schema.methods.get(PICKER_SELECT)
                .and_then(|method| method.required_capability.as_ref())
                .is_some_and(|cap| grants.contains(cap));
            let modes = crate::chat_mode_policy::allowed_modes(&grants.into_iter().collect(), kind);
            let section = catalog_providers().await.map_err(RuntimeError::before_effect)?;
            let modes: Vec<_> = modes.into_iter().map(|mode| {
                json!({ "id": mode, "label": mode_label(mode, kind) })
            }).collect();
            Ok(json!({
                "modes": modes, "providers": section.items, "help": section.help,
                "can_select": can_select,
            }))
        }
        PICKER_MODELS => {
            let PickerModelsInput { provider } = PickerModelsInput::deserialize(args).map_err(decode)?;
            require_provider(ctx, method, &provider)?;
            // Offer only what PickerSelect can commit for the committed mode's
            // agent: an eligible API-key or OAuth profile targeting exactly that model.
            // Discovery alone advertises models this identity cannot select.
            if let Some((mode, alias)) = committed_picker_alias(ctx).await {
                let document = read_config_document().await.map_err(RuntimeError::before_effect)?;
                if let Some(native) = developer_agent(&document, mode, &alias)? {
                    let (family, model) = current_selection(&document, &native)?;
                    let models: Vec<&str> = (family == provider).then_some(model).into_iter().collect();
                    return Ok(json!({ "provider": provider, "models": models, "live": false }));
                }
                let mut listing = catalog_models(&provider).await.map_err(RuntimeError::before_effect)?;
                let current = binding(&document, &alias)?;
                let selectable = |model: &str| selection_target(&document, current, &alias, &provider, model).is_some();
                listing.models.retain(|model| selectable(model));
                // Custom endpoints and subscription profiles need not appear in discovery.
                for model in eligible_models(&document, &provider) {
                    if !listing.models.contains(&model) && selectable(&model) {
                        listing.models.push(model);
                    }
                }
                return serde_json::to_value(listing).map_err(decode);
            }
            serde_json::to_value(catalog_models(&provider).await.map_err(RuntimeError::before_effect)?)
                .map_err(decode)
        }
        PICKER_SELECTION => {
            let PickerModeInput { mode } = PickerModeInput::deserialize(args).map_err(decode)?;
            let alias = own_alias(ctx, mode).await?;
            let document = read_config_document().await.map_err(RuntimeError::before_effect)?;
            let alias = developer_agent(&document, mode, &alias)?.unwrap_or(alias);
            let (provider, model) = current_selection(&document, &alias)?;
            Ok(json!({ "mode": mode, "provider": provider, "model": model }))
        }
        _ => Err(RuntimeError::unsupported("unknown picker read")),
    }
}

fn require_provider(ctx: &BackendContext<'_>, method: &str, provider: &str) -> Result<(), RuntimeError> {
    let declared = ctx.schema.methods.get(method)
        .and_then(|decl| decl.args.get("properties"))
        .and_then(|props| props.get("provider"))
        .and_then(|field| field.get("enum"))
        .and_then(|keys| keys.as_array())
        .is_some_and(|keys| keys.iter().any(|key| key.as_str() == Some(provider)));
    if !declared {
        return Err(RuntimeError::denied("unknown ZeroClaw provider"));
    }
    Ok(())
}

pub(super) async fn select(
    ctx: &BackendContext<'_>,
    args: &Value,
    operation: Arc<tokio::sync::MutexGuard<'static, ()>>,
) -> Result<Value, RuntimeError> {
    let PickerSelectInput { mode, provider, model } = PickerSelectInput::deserialize(args)
        .map_err(|error| RuntimeError::before_effect(error.into()))?;
    // Nothing below writes until the PUT. A refusal here leaves ZeroClaw's
    // configuration untouched, so it must not be reported as outcome unknown.
    let prepared = async {
        let context = project::current_chat_context(ctx).await.map_err(RuntimeError::before_effect)?;
        require_committed(mode, context.mode)?;
        require_provider(ctx, PICKER_SELECT, &provider)?;
        let alias = own_alias(ctx, mode).await?;
        if !crate::identity_mcp::owns_agent(ctx.runtime, &alias, ctx.caller).await {
            return Err(RuntimeError::denied("only the agent owner may change its model"));
        }
        let document = read_config_document().await.map_err(RuntimeError::before_effect)?;
        if let Some(native) = developer_agent(&document, mode, &alias)? {
            if current_selection(&document, &native)? == (provider.as_str(), model.as_str()) {
                return Ok(None);
            }
            return Err(RuntimeError::denied("Developer mode uses the configured ChatGPT model"));
        }
        let current = binding(&document, &alias)?;
        let target = selection_target(&document, current, &alias, &provider, &model)
            .ok_or_else(|| RuntimeError::denied("no unique configured connection for this provider and model"))?;
        if current == target {
            return Ok(None);
        }
        drop(document);
        ctx.runtime.authorize_nested(ctx.caller, PLUGIN_NAME, PICKER_SELECT).await?;
        let context = project::current_chat_context(ctx).await.map_err(RuntimeError::before_effect)?;
        require_committed(mode, context.mode)?;
        if !crate::identity_mcp::owns_agent(ctx.runtime, &alias, ctx.caller).await {
            return Err(RuntimeError::denied("agent ownership changed"));
        }
        Ok::<_, RuntimeError>(Some((alias, target)))
    }
    .await
    .map_err(RuntimeError::refused_before_effect)?;
    let Some((alias, target)) = prepared else {
        return Ok(json!({ "mode": mode, "provider": provider, "model": model }));
    };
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

async fn committed_picker_alias(ctx: &BackendContext<'_>) -> Option<(ChatMode, String)> {
    let context = project::current_chat_context(ctx).await.ok()?;
    Some((context.mode, own_alias(ctx, context.mode).await.ok()?))
}

// Only inference changes agents. Tool calls on either native agent still
// enter through the member's original MCP bundle and its admitted chat turn.
pub(crate) async fn inference_alias(agent: &str, mode: ChatMode) -> anyhow::Result<String> {
    if mode != ChatMode::ControlPlane || !agent.starts_with("identity_") {
        return Ok(agent.to_owned());
    }
    let document = read_config_document().await?;
    Ok(developer_agent(&document, mode, agent)?.unwrap_or_else(|| agent.to_owned()))
}

fn developer_agent(document: &Value, mode: ChatMode, agent: &str) -> Result<Option<String>, RuntimeError> {
    if mode != ChatMode::ControlPlane || !agent.starts_with("identity_")
        || binding(document, agent)? != format!("custom.gnoppix_{agent}")
    {
        return Ok(None);
    }
    let native = format!("developer_{agent}");
    let base = &document["agents"][agent];
    let dev = &document["agents"][&native];
    let profile = &document["providers"]["models"]["openai"]["gnoppix_developer"];
    // Provisioning links the native default workspace to the member's.
    // Refuse a stale provision if either agent changes independently.
    let same_scope = base.as_object().zip(dev.as_object()).is_some_and(|(base, dev)| {
        base.len() == dev.len()
            && base.iter().all(|(k, v)| {
                k == "model_provider" || k == "risk_profile" || dev.get(k) == Some(v)
            })
    });
    if !same_scope
        || base["risk_profile"] != "identity_mcp_only" || base["mcp_bundles"] != json!([format!("id_{agent}")])
        || dev["risk_profile"] != "developer"
        || binding(document, &native)? != "openai.gnoppix_developer"
        || profile["requires_openai_auth"] != true || profile["wire_api"] != "responses"
        || ["kind", "uri", "api_key", "extra_headers", "fallback", "fallback_models"].iter()
            .any(|field| !profile[*field].is_null())
        || model_id(profile) != Some("gpt-6.2-astra")
    {
        return Err(RuntimeError::unsupported_before_effect("member Developer profile unavailable"));
    }
    Ok(Some(native))
}

fn eligible_models(document: &Value, provider: &str) -> Vec<String> {
    let mut models = Vec::new();
    let Some(aliases) = document["providers"]["models"].get(provider).and_then(Value::as_object) else {
        return models;
    };
    for (name, profile) in aliases {
        if threetched::picker_profile_ref(&format!("{provider}.{name}")).is_none() {
            continue;
        }
        if let Some(model) = eligible_model(provider, profile) {
            if !models.iter().any(|entry| entry == model) {
                models.push(model.to_owned());
            }
        }
    }
    models
}

// A dedicated route must never fall through to a shared-mode permission.
fn dedicated_route(session_id: &str, alias: &str) -> Result<bool, RuntimeError> {
    if !alias.starts_with("identity_") {
        return Ok(false);
    }
    if super::identity_agent_alias(session_id).as_deref() != Some(alias) {
        return Err(RuntimeError::denied("picker agent belongs to another identity"));
    }
    Ok(true)
}

async fn own_alias(ctx: &BackendContext<'_>, mode: ChatMode) -> Result<String, RuntimeError> {
    let (allowed, _) = project::allowed_modes(ctx).await.map_err(RuntimeError::before_effect)?;
    if !allowed.contains(&mode) {
        return Err(RuntimeError::denied("chat mode is not admitted for this identity"));
    }
    // Use exactly the same route as Turn, including the dedicated identity
    // agent that takes precedence over every mode (even UI rendering).
    let alias = super::chat_agent_alias(ctx, mode).await.map_err(RuntimeError::before_effect)?;
    if dedicated_route(&ctx.caller.session_id, &alias)? {
        return Ok(alias);
    }
    if mode == ChatMode::UiRender {
        // render_chat_alias already checked the owner or native subsidiary.
        return Ok(alias);
    }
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

// Any admitted mode may change its own agent's model (own_alias checks
// admission and ownership). The request must name the committed mode, so a
// stale page cannot rebind the agent of a mode the session has left.
fn require_committed(requested: ChatMode, committed: ChatMode) -> Result<(), RuntimeError> {
    if requested != committed {
        return Err(RuntimeError::denied("model changes apply to the committed chat mode"));
    }
    Ok(())
}

// The model field accepts a typed ID even when upstream discovery is offline.
// Resolve that exact pair privately at write time. Do not copy credentials,
// change a shared provider's model, or select a credential by iteration order.
fn selection_target(
    document: &Value,
    current: &str,
    agent: &str,
    family: &str,
    model: &str,
) -> Option<String> {
    // A privately provisioned member profile stays with its identity agent.
    let pinned = format!("custom.gnoppix_{agent}");
    if current == pinned {
        return (family == "custom" && offered_model(document, current) == Some(model))
            .then_some(pinned);
    }
    let aliases = document["providers"]["models"].get(family)?.as_object()?;
    let mut target = None;
    let mut ambiguous = false;
    for (name, profile) in aliases {
        if (family == "custom" && name.starts_with("gnoppix_identity_"))
            || eligible_model(family, profile) != Some(model) {
            continue;
        }
        let reference = format!("{family}.{name}");
        if threetched::picker_profile_ref(&reference).is_none() {
            continue;
        }
        if reference == current {
            return Some(reference);
        }
        // The gateway owner provisions go_<agent> and retains it on a switch.
        if reference.strip_prefix("opencode.go_") == Some(agent) {
            target = Some(reference);
            ambiguous = false;
        } else if target.is_none() {
            target = Some(reference);
        } else if target.as_deref().and_then(|s| s.strip_prefix("opencode.go_")) != Some(agent) {
            ambiguous = true;
        }
    }
    if ambiguous { None } else { target }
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
    fn dedicated_picker_route_cannot_cross_sessions() {
        let session = "c56fdfc5-8e90-9f48-cdf0-427472a1b3b3";
        let alias = "identity_c56fdfc58e909f48cdf0427472a1b3b3";
        assert!(matches!(dedicated_route(session, alias), Ok(true)));
        assert!(dedicated_route("08141551-cf01-4eff-94d1-95794928cb83", alias).is_err());
        assert!(dedicated_route(session, "identity_c56fdfc5").is_err());
        assert!(matches!(dedicated_route(session, "ui_render"), Ok(false)));
    }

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
    fn changing_models_is_allowed_in_any_mode_but_only_the_committed_one() {
        for requested in crate::chat_mode_policy::ALL_MODES {
            for committed in crate::chat_mode_policy::ALL_MODES {
                assert_eq!(require_committed(requested, committed).is_ok(), requested == committed);
            }
        }
    }

    #[test]
    fn typed_model_ids_resolve_to_owned_or_unique_credentials_only() {
        let profile = json!({
            "model": "shared", "api_key": "***MASKED***",
            "extra_headers": {"x-opencode-session": "***MASKED***"}
        });
        let document = json!({"providers": {"models": {"opencode": {
            "go_accountability": profile, "go_dashboard": profile,
            "go_control_plane": profile, "go_cp_route_shared": profile
        }}}});
        let resolve = |current, agent, model| selection_target(&document, current, agent, "opencode", model);
        assert_eq!(resolve("custom.other", "dashboard", "shared").as_deref(), Some("opencode.go_dashboard"));
        assert_eq!(resolve("opencode.go_cp_route_shared", "dashboard", "shared").as_deref(), Some("opencode.go_cp_route_shared"));
        assert!(resolve("custom.other", "unknown", "shared").is_none());
        assert!(resolve("custom.other", "dashboard", "missing").is_none());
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
