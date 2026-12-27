//! Native chat/provider adapters for the fresh bridge.
//!
//! The pinned threetched runtime owns inference and provider selection. This
//! module owns no provider mapping, credential mint, or unscoped host tool set.
//! Durable conversations, episodes and generation documents retain their existing
//! owners; the parent Runtime commits their observations before returning receipts.

use crate::{
    core::{BackendStateUpdate, StateScope},
    runtime::{BackendContext, BackendOutcome, Runtime, RuntimeError, VerifiedCaller},
};
use anyhow::{Context, Result, ensure};
use op_cozo_store::CozoGraphShuttle;
use op_plugins::state_plugins::{
    model_registry as registry,
    runtime_documents::{RuntimeDocuments, runtime_documents},
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::sync::LazyLock;
use std::{path::PathBuf, sync::Arc};

/// One threetched CLI call at a time. The guard is held across the child and
/// the receipt so a second call cannot restart the gateway underneath it.
static THREETCHED_OPERATION: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

#[path = "runtime_chat_conversations.rs"]
mod conversations;
#[path = "gateway_picker.rs"]
mod gateway_picker;
pub(crate) use gateway_picker::inference_alias;
#[path = "runtime_chat_ctl.rs"]
mod ctl;
#[path = "runtime_chat_recall.rs"]
mod recall;
pub(crate) struct ChatRuntime {
    documents: Arc<RuntimeDocuments>,
    registry: Arc<CozoGraphShuttle>,
    chatbot: ctl::ChatbotBackend,
    conversations: conversations::ConversationBackend,
}

impl ChatRuntime {
    pub(crate) async fn open() -> Result<Self> {
        let documents = runtime_documents().await?;
        let shared = documents.shared_store();
        let (registry, episodes, conversations) = blocking(move || {
            let registry = Arc::new(open_store(
                "MODEL_REGISTRY_DB_PATH",
                "/var/lib/op-dbus/model-registry.db",
            )?);
            let episodes = Arc::new(open_store(
                "CTL_PLANE_CHATBOT_EPISODE_DB_PATH",
                "/var/lib/op-dbus/chatbot-episodes.db",
            )?);
            let conversations = Arc::new(open_store(
                "CHAT_RESPONSE_DB_PATH",
                "/var/lib/op-dbus/chat-responses.db",
            )?);
            registry.ensure_distinct_from(&episodes)?;
            registry.ensure_distinct_from(&conversations)?;
            episodes.ensure_distinct_from(&conversations)?;
            registry.ensure_distinct_from(&shared)?;
            episodes.ensure_distinct_from(&shared)?;
            conversations.ensure_distinct_from(&shared)?;
            registry.initialize_model_registry_store()?;
            episodes.initialize_chatbot_episode_store()?;
            conversations.initialize_chat_response_store()?;
            Ok((registry, episodes, conversations))
        })
        .await?;
        Ok(Self {
            chatbot: ctl::ChatbotBackend::new(episodes, documents.clone()),
            conversations: conversations::ConversationBackend::new(conversations),
            registry,
            documents,
        })
    }

    pub(crate) fn episode_store(&self) -> Arc<CozoGraphShuttle> {
        self.chatbot.store.clone()
    }

    pub(crate) fn conversation_store(&self) -> Arc<CozoGraphShuttle> {
        self.conversations.store.clone()
    }

    pub(crate) fn ensure_distinct_from(&self, store: &CozoGraphShuttle) -> Result<()> {
        self.registry.ensure_distinct_from(store)?;
        self.chatbot.store.ensure_distinct_from(store)?;
        self.conversations.store.ensure_distinct_from(store)?;
        Ok(())
    }

    pub(crate) async fn record_gateway_turn(
        &self,
        ctx: &BackendContext<'_>,
        chat_id: &str,
        message: &str,
        answer: &str,
        agent: &str,
    ) -> Result<()> {
        self.conversations.record_gateway_turn(ctx, chat_id, message, answer, agent).await
    }

    pub(crate) async fn clear_gateway_history(
        &self,
        ctx: &BackendContext<'_>,
        chat_id: &str,
    ) -> Result<bool> {
        let _turns = self.conversations.operation.lock().await;
        let _episodes = self.chatbot.operation.lock().await;
        ctx.caller.authority.revalidate().await?;
        let conversation = conversations::gateway_conversation_id(ctx.caller, chat_id);
        let scope = op_cozo_store::EpisodeScope {
            principal_id: ctx.caller.principal_id.clone(),
            session_id: ctx.caller.session_id.clone(),
            session_genesis: ctx.caller.session_genesis.clone(),
        };
        let identities = ctx.runtime.identity_store().clone();
        let episodes = self.episode_store();
        let chats = self.conversations.store.clone();
        let (removed, episode_snapshot) = blocking(move || {
            let (kind, name) = crate::chat_mode_policy::session_identity(&identities, &scope.session_id)?;
            let id = crate::chat_mode_policy::recorded_control_plane_conversation_id(
                kind, name.as_deref(), &conversation,
            )?;
            let snapshot = episodes.clear_conversation_episodes(&scope, &id)?;
            let removed = chats.clear_chat_conversation(&scope.principal_id, &conversation)?;
            Ok((removed, snapshot))
        }).await?;
        let cleared = removed || episode_snapshot.is_some();
        if let Some(snapshot) = episode_snapshot {
            ctx.runtime.publish_backend_state(ctx.caller, "ctl_plane_chatbot",
                BackendStateUpdate::Fields(ctl::episode_state(snapshot)?), private_scope(ctx.caller)).await?;
        }
        if removed {
            let state = self.conversations.snapshot(&ctx.caller.principal_id).await?;
            ctx.runtime.publish_backend_state(ctx.caller, "chat_response",
                BackendStateUpdate::Fields(state), private_scope(ctx.caller)).await?;
        }
        Ok(cleared)
    }

    pub(crate) async fn commit_episode(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        episode: op_cozo_store::ScopedEpisodeRecord,
    ) -> Result<(), RuntimeError> {
        let _guard = self.chatbot.operation.clone().lock_owned().await;
        caller.authority.revalidate().await?;
        if episode.scope.principal_id != caller.principal_id
            || episode.scope.session_id != caller.session_id
            || episode.scope.session_genesis != caller.session_genesis
        {
            return Err(RuntimeError::denied(
                "episode owner differs from the verified caller",
            ));
        }
        let store = self.episode_store();
        let snapshot =
            blocking(move || Ok(store.insert_scoped_episode_and_snapshot(&episode, 32)?))
                .await
                .map_err(RuntimeError::unknown)?;
        runtime
            .publish_backend_state(
                caller,
                "ctl_plane_chatbot",
                BackendStateUpdate::Fields(ctl::episode_state(snapshot)?),
                private_scope(caller),
            )
            .await
    }

    pub(crate) async fn dispatch(
        &self,
        ctx: &BackendContext<'_>,
        plugin: &str,
        method: &str,
        args: &Value,
    ) -> Result<BackendOutcome, RuntimeError> {
        match plugin {
            "chat_response" => self.conversations.dispatch(ctx, method, args).await,
            "ctl_plane_chatbot" => self.chatbot.dispatch(ctx, method, args).await,
            "gemma_brain" => {
                crate::runtime_workspace::dispatch_gemma_workspace(ctx, method, args).await
            }
            "model_registry" => self
                .models(ctx, method, args)
                .await
                .map_err(RuntimeError::from),
            "persona" => self
                .persona(ctx, method, args)
                .await
                .map_err(RuntimeError::from),
            "jev" => {
                let source = ctx
                    .schema
                    .example
                    .as_ref()
                    .context("sealed jev discovery descriptor is absent")?;
                let source = serde_json::from_value(serde_json::to_value(source)?)?;
                ctx.runtime
                    .authorize_nested(ctx.caller, plugin, method)
                    .await?;
                let command = op_plugins::state_plugins::sdk_cli::guest_command(
                    plugin, method, args, &source,
                )
                .map_err(RuntimeError::before_effect)?;
                let delegated = crate::runtime_execution_delegation::execute_command(
                    ctx,
                    op_plugins::state_plugins::execution_delegation::CanonicalExecutorRole::SdkExecutor,
                    None,
                    crate::runtime_execution_delegation::SDK_PROJECT_ID,
                    &source.binary,
                    false,
                    command,
                    None,
                    300,
                )
                .await?;
                let output = delegated.output;
                if output.exit_code != 0 {
                    return Err(RuntimeError::unknown(anyhow::anyhow!(
                        "jev.{method} exited {} in the delegated SDK executor: {}",
                        output.exit_code,
                        output.stderr.trim()
                    )));
                }
                let result: Value = serde_json::from_str(output.stdout.trim())
                    .context("delegated jev command did not print JSON")
                    .map_err(RuntimeError::unknown)?;
                if !result
                    .get("model")
                    .and_then(Value::as_str)
                    .is_some_and(|model| !model.is_empty())
                    || !result.get("answers").is_some_and(Value::is_object)
                {
                    return Err(RuntimeError::unknown(anyhow::anyhow!(
                        "delegated jev.{method} output is missing model or answers"
                    )));
                }
                Ok(unchanged(ctx, result))
            }
            "chat_sdk" if method == op_plugins::state_plugins::chat_sdk::TURN_METHOD => {
                crate::gateway_chat::turn(ctx, args).await
            }
            "chat_sdk" if method == op_plugins::state_plugins::chat_sdk::CLEAR_MEMORY_METHOD => {
                crate::gateway_chat::clear_memory(ctx, args).await
            }
            "ai_sdk" | "chat_sdk" => {
                let source = ctx
                    .schema
                    .example
                    .as_ref()
                    .context("sealed sdk cli discovery descriptor is absent")
                    .map_err(RuntimeError::before_effect)?;
                let source = serde_json::to_value(source).map_err(|error: serde_json::Error| {
                    RuntimeError::before_effect(error.into())
                })?;
                let source =
                    serde_json::from_value(source).map_err(|error: serde_json::Error| {
                        RuntimeError::before_effect(error.into())
                    })?;
                ctx.runtime
                    .authorize_nested(ctx.caller, plugin, method)
                    .await?;
                // Model requests are answered inside SDK commands (below); the
                // sealed method is not a door of its own.
                if plugin == "ai_sdk" && method == op_plugins::state_plugins::ai_sdk::MODEL_METHOD {
                    return Err(RuntimeError::denied(
                        "complete_text is answered inside ai_sdk commands; call the SDK command",
                    ));
                }
                let label = format!("{plugin}.{method}");
                // The command runs only in the exact committed SDK executor
                // identity's container. When the AI SDK needs the model it stops with the
                // request; the bridge answers it on the agent the picker bound
                // (that profile's model string) and runs the command again with
                // the replies so far. Each process has its own child receipt;
                // the chatbot requestor never receives direct exec authority.
                let mut request_args = args.clone();
                let mut replies: Vec<Value> = Vec::new();
                let result = loop {
                    if !replies.is_empty() {
                        request_args
                            .as_object_mut()
                            .context("sdk command arguments are not an object")
                            .map_err(RuntimeError::before_effect)?
                            .insert(
                                "__opdbus_model_replies".into(),
                                Value::Array(replies.clone()),
                            );
                    }
                    let command = op_plugins::state_plugins::sdk_cli::guest_command(
                        plugin,
                        method,
                        &request_args,
                        &source,
                    )
                    .map_err(RuntimeError::before_effect)?;
                    let delegated = crate::runtime_execution_delegation::execute_command(
                        ctx,
                        op_plugins::state_plugins::execution_delegation::CanonicalExecutorRole::SdkExecutor,
                        None,
                        crate::runtime_execution_delegation::SDK_PROJECT_ID,
                        &source.binary,
                        false,
                        command,
                        None,
                        3600,
                    )
                    .await?;
                    let output = delegated.output;
                    if output.exit_code != 0 {
                        return Err(RuntimeError::unknown(anyhow::anyhow!(
                            "{label} exited {} in the delegated SDK executor: {}",
                            output.exit_code,
                            output.stderr.trim()
                        )));
                    }
                    let result: Value = serde_json::from_str(output.stdout.trim())
                        .context("delegated SDK command did not print JSON")
                        .map_err(RuntimeError::unknown)?;
                    let Some(need) = result.get("__opdbus_need_model").cloned() else {
                        break result;
                    };
                    if replies.len() >= 4 {
                        return Err(RuntimeError::unsupported(
                            "the model request did not finish",
                        ));
                    }
                    let content = answer_picker_model(ctx, &need).await?;
                    replies.push(json!({
                        "content": content,
                        "status": "stop",
                        "model": request_args.get("model").cloned().unwrap_or(Value::Null),
                    }));
                };
                // The canvas may only use catalog components. A component the
                // catalog lacks is the one rejection that asks the model to
                // compose it from catalog components (crate::chat_components).
                let mut result = result;
                let composites = match render_catalog(ctx, plugin, args, &mut result).await? {
                    CanvasCheck::NotInCatalog => return Ok(unchanged(ctx, result)),
                    CanvasCheck::Rendered(composites) => composites,
                };
                if !composites.is_empty() {
                    crate::chat_components::register(&ctx.caller.principal_id, composites)
                        .map_err(RuntimeError::unknown)?;
                }
                Ok(unchanged(ctx, result))
            }
            "threetched" => {
                use op_plugins::state_plugins::threetched;
                if matches!(
                    method,
                    threetched::PICKER_OPTIONS | threetched::PICKER_MODELS | threetched::PICKER_SELECTION
                ) {
                    ctx.runtime.authorize_nested(ctx.caller, plugin, method).await?;
                    let result = gateway_picker::read(ctx, method, args).await?;
                    return Ok(unchanged(ctx, result));
                }
                let guard = Arc::new(THREETCHED_OPERATION.lock().await);
                let result = async {
                    if method == threetched::PICKER_SELECT {
                        ctx.runtime.authorize_nested(ctx.caller, plugin, method).await
                            .map_err(RuntimeError::refused_before_effect)?;
                        return gateway_picker::select(ctx, args, guard.clone()).await;
                    }
                    let source = ctx
                        .schema
                        .example
                        .as_ref()
                        .context("sealed threetched discovery descriptor is absent")?;
                    let source = serde_json::from_value(serde_json::to_value(source)?)?;
                    let args = &own_agent_threetched_args(ctx, method, args).await?;
                    ctx.runtime.authorize_nested(ctx.caller, plugin, method).await?;
                    threetched::dispatch(method, args, &source, guard.clone())
                        .await
                        .map_err(RuntimeError::unknown)
                }
                .await
                .map_err(|error| error.with_guard(Box::new(guard.clone())))?;
                // A config.set that changes config.toml restarts the shared
                // gateway inside the threetched plugin (digest-gated); a second
                // restart here would drop in-flight turns again.
                let mut outcome = unchanged(ctx, result);
                outcome.guard = Some(Box::new(guard));
                Ok(outcome)
            }
            _ => Err(RuntimeError::unsupported(format!(
                "unknown chat backend {plugin}.{method}"
            ))),
        }
    }

    async fn models(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        args: &Value,
    ) -> Result<BackendOutcome> {
        use crate::model_registry_dispatch as backend;
        ctx.caller.authority.revalidate().await?;
        let env = backend::Environment::from_env();
        let result = match method {
            "list_providers" => {
                serde_json::to_value(backend::list_providers(&env, self.registry.clone()).await?)?
            }
            "list_models" => serde_json::to_value(
                backend::list_models(&env, self.registry.clone(), decode_args(args)?).await?,
            )?,
            "refresh" => serde_json::to_value(
                backend::refresh(
                    &env,
                    &backend::HttpLister,
                    self.registry.clone(),
                    decode_args(args)?,
                )
                .await
                .map_err(RuntimeError::unknown)?,
            )?,
            "set_model_profile" => serde_json::to_value(
                backend::set_model_profile(&env, self.registry.clone(), decode_args(args)?)
                    .await
                    .map_err(RuntimeError::unknown)?,
            )?,
            "maintain_credentials" => serde_json::to_value(
                backend::maintain_credentials(&env, decode_args(args)?)
                    .await
                    .map_err(RuntimeError::unknown)?,
            )?,
            "native_list_providers" => {
                anyhow::bail!(
                    "read the ZeroClaw catalog through threetched.PickerOptions and threetched.PickerModels"
                )
            }
            _ => anyhow::bail!("unknown model_registry method {method}"),
        };
        // Models are durable rows returned by the paged methods, not fields in
        // ModelRegistryState. Only its declared configuration is projected.
        let state = serde_json::to_value(registry::ModelRegistryState {
            providers_path: env
                .providers_path
                .to_str()
                .context("provider path is not UTF-8")?
                .to_owned(),
            secrets_dir: env
                .secrets_dir
                .to_str()
                .context("secrets path is not UTF-8")?
                .to_owned(),
            ..registry::ModelRegistryState::default()
        })?;
        Ok(BackendOutcome {
            result,
            state: BackendStateUpdate::Fields(state),
            scope: StateScope::Public,
            additional: Vec::new(),
            guard: None,
        })
    }

    async fn persona(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        args: &Value,
    ) -> Result<BackendOutcome> {
        if method == "execute" {
            let input: op_plugins::state_plugins::persona::ExecuteInput = decode_args(args)?;
            let declaration = op_plugins::state_plugins::cognitive_agents::catalog_agent_method(
                &input.agent_type,
                &input.operation,
            )
            .context("persona operation is not in the native agent catalog")?;
            let mut arguments = match input.args {
                Some(Value::Object(arguments)) => arguments,
                Some(_) => anyhow::bail!(
                    "persona arguments must be an object matching the declared cognitive method"
                ),
                None => serde_json::Map::new(),
            };
            if let Some(query) = input.query {
                let schema = serde_json::to_value(&declaration.declaration.args)?;
                let key = if schema["properties"].get("question").is_some() {
                    "question"
                } else {
                    "query"
                };
                arguments.insert(key.into(), Value::String(query));
            }
            if let Some(path) = input.path {
                arguments.insert("path".into(), Value::String(path));
            }
            let result = ctx
                .runtime
                .call_nested(
                    ctx.caller,
                    "cognitive",
                    &declaration.declaration.name,
                    Value::Object(arguments),
                )
                .await?;
            let success = result
                .result
                .get("success")
                .and_then(Value::as_bool)
                .or_else(|| result.result.get("ok").and_then(Value::as_bool))
                .or_else(|| result.result.get("valid").and_then(Value::as_bool))
                .or_else(|| {
                    result
                        .result
                        .get("exit_code")
                        .and_then(Value::as_i64)
                        .map(|code| code == 0)
                })
                .unwrap_or(true);
            return Ok(unchanged(
                ctx,
                serde_json::to_value(op_plugins::state_plugins::persona::ExecuteOutput {
                    success,
                    agent_type: input.agent_type,
                    operation: input.operation,
                    data: result.result,
                    message: None,
                    metadata: None,
                })?,
            ));
        }
        if method == "authenticate" {
            return Err(RuntimeError::unsupported("persona.authenticate has no retained credential verification owner; use the existing SID1/OIA1 admission surface").into());
        }
        let result =
            op_plugins::state_plugins::persona::dispatch_persona_method(method, args).await?;
        Ok(unchanged(ctx, result))
    }
}

pub(crate) async fn subsidiary_agent_alias(ctx: &BackendContext<'_>) -> Result<Option<String>> {
    let Some(scope) = crate::runtime::subsidiary::resolve(ctx).await? else {
        return Ok(None);
    };
    let id =
        uuid::Uuid::parse_str(scope.native_uuid()).context("invalid subsidiary native UUID")?;
    Ok(Some(format!("subsidiary_{}", id.simple())))
}

/// The picker's native ZeroClaw calls name the caller's own agent `@self`. The
/// host substitutes the agent that answers this identity's SDK chat. A
/// subsidiary has no Personal mode and may only list and read its own binding.
async fn own_agent_threetched_args(
    ctx: &BackendContext<'_>,
    method: &str,
    args: &Value,
) -> Result<Value, RuntimeError> {
    let subsidiary = subsidiary_agent_alias(ctx)
        .await
        .map_err(RuntimeError::before_effect)?;
    let own = subsidiary.clone().unwrap_or_else(|| "dashboard".to_owned());
    let mut args = args.clone();
    if let Some(items) = args.get_mut("arguments").and_then(Value::as_array_mut) {
        for item in items.iter_mut() {
            if let Some(text) = item
                .as_str()
                .filter(|text| text.starts_with("agents.@self."))
            {
                *item = Value::String(text.replacen("@self", &own, 1));
            }
        }
    }
    let arguments = args.get("arguments").and_then(Value::as_array);
    let first = arguments
        .and_then(|items| items.first())
        .and_then(Value::as_str)
        .unwrap_or("");
    let own_provider = format!("agents.{own}.model_provider");
    if method == "config.set" && first.starts_with("agents.") && first.ends_with(".model_provider") {
        return Err(RuntimeError::denied("use the Personal picker to change a chat model"));
    }
    if subsidiary.is_none() {
        return Ok(args);
    }
    let profiles = json!(["providers.models"]);
    let admitted = match method {
        "config.list" => {
            (args.get("--filter") == Some(&profiles) || args.get("-f") == Some(&profiles))
                && args.get("--secrets").and_then(Value::as_bool) != Some(true)
                && arguments.is_none_or(|items| items.is_empty())
        }
        "config.get" => {
            arguments.is_some_and(|items| items.len() == 1)
                && (first == own_provider
                    || (first.starts_with("providers.models.") && first.ends_with(".model")))
        }
        _ => false,
    };
    if !admitted {
        return Err(RuntimeError::denied(
            "a subsidiary may list model profiles and read only its own agent's model_provider",
        ));
    }
    Ok(args)
}

/// The ZeroClaw agent for this identity and mode. Whether a subsidiary's own
/// agent exists is read from the gateway's live config.
pub(super) async fn chat_agent_alias(
    ctx: &BackendContext<'_>,
    mode: op_plugins::state_plugins::project::ChatMode,
) -> Result<String> {
    agent_alias_for_caller(ctx.runtime, ctx.caller, mode).await
}

async fn agent_alias_for_caller(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    mode: op_plugins::state_plugins::project::ChatMode,
) -> Result<String> {
    use op_plugins::state_plugins::project::ChatMode;
    // An identity with its own agent (an evaluation instance) chats there in
    // every mode. Its Developer and Render modes stay on that agent, like a
    // subsidiary's Admin stays in its container: the host `control_plane`
    // and `ui_render` agents can run host tools, and a grant or a chatbot
    // owner link held by an evaluation identity must not reach them.
    if let Some(alias) = identity_agent_alias(&caller.session_id) {
        if crate::gateway_chat::agent_exists(&alias).await? {
            return Ok(alias);
        }
    }
    if mode == ChatMode::Accountability {
        return Ok("accountability".into());
    }
    let scope = crate::runtime::subsidiary::caller_scope(runtime, caller).await?;
    if mode == ChatMode::UiRender {
        return gateway_picker::render_chat_alias(runtime, caller, scope).await;
    }
    if let Some(scope) = scope {
        let id = uuid::Uuid::parse_str(scope.native_uuid()).context("invalid subsidiary native UUID")?;
        let alias = format!("subsidiary_{}", id.simple());
        if crate::gateway_chat::agent_exists(&alias).await? {
            return Ok(alias);
        }
        // A subsidiary's Admin mode is root for its own container only.
        ensure!(
            mode != ChatMode::ControlPlane,
            "subsidiary control-plane mode has no native agent; refusing host control_plane"
        );
    }
    if mode == ChatMode::ControlPlane {
        Ok("control_plane".into())
    } else {
        Ok("dashboard".into())
    }
}

/// `identity_<session simple hex>`, the agent alias an identity owns when the
/// gateway config gives it one. The identity MCP resolves it back.
fn identity_agent_alias(session_id: &str) -> Option<String> {
    let id = uuid::Uuid::parse_str(session_id).ok()?;
    Some(format!("identity_{}", id.simple()))
}

#[cfg(test)]
mod identity_agent_alias_tests {
    use super::identity_agent_alias;

    #[test]
    fn session_uuid_maps_to_simple_hex_alias() {
        assert_eq!(
            identity_agent_alias("c56fdfc5-8e90-9f48-cdf0-427472a1b3b3").as_deref(),
            Some("identity_c56fdfc58e909f48cdf0427472a1b3b3")
        );
    }

    #[test]
    fn non_uuid_session_has_no_alias() {
        assert_eq!(identity_agent_alias("not-a-session"), None);
    }
}

/// `generateText` and `streamText` require `model` to be the string the picker
/// stored. A null model, or UI messages (`parts`) in place of a prompt, is the
/// chat body sent without that string. The stored mode selects the agent; the
/// agent's profile holds the model string. Other arguments are left alone.
pub(crate) async fn with_picker_model(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    plugin: &str,
    method: &str,
    args: Value,
) -> Value {
    if plugin != "ai_sdk" || !matches!(method, "generateText" | "streamText") {
        return args;
    }
    let Value::Object(mut fields) = args else {
        return args;
    };
    if let Some(text) = ui_message_text(fields.get("messages")) {
        fields.remove("messages");
        let prompt_missing = fields
            .get("prompt")
            .and_then(Value::as_str)
            .is_none_or(|prompt| prompt.trim().is_empty());
        if prompt_missing {
            fields.insert("prompt".into(), Value::String(text));
        }
    }
    let model_set = fields
        .get("model")
        .and_then(Value::as_str)
        .is_some_and(|model| !model.trim().is_empty());
    if !model_set {
        if let Some(model) = picker_model_string(runtime, caller).await {
            fields.insert("model".into(), Value::String(model));
        }
    }
    Value::Object(fields)
}

/// Text of a chat-UI message list (`role` + `parts`). Model messages carry
/// `content` and are not rewritten.
fn ui_message_text(messages: Option<&Value>) -> Option<String> {
    let messages = messages?.as_array()?;
    if messages.is_empty() {
        return None;
    }
    let mut text = Vec::new();
    for message in messages {
        let message = message.as_object()?;
        if message.contains_key("content") {
            return None;
        }
        let parts = message.get("parts")?.as_array()?;
        for part in parts {
            if part.get("type").and_then(Value::as_str) == Some("text") {
                if let Some(line) = part.get("text").and_then(Value::as_str) {
                    if !line.is_empty() {
                        text.push(line);
                    }
                }
            }
        }
    }
    let joined = text.join("\n");
    if joined.trim().is_empty() {
        None
    } else {
        Some(joined)
    }
}

/// One model reply for an `ai_sdk` command, on the agent the picker bound for
/// this caller's stored mode. The profile that agent points at holds the model
/// string. The gateway session is new, so it does not join the caller's chat.
async fn answer_picker_model(
    ctx: &BackendContext<'_>,
    need: &Value,
) -> Result<String, RuntimeError> {
    use op_plugins::state_plugins::chat_response_methods::ChatMessage;
    let mode = stored_chat_mode(ctx.runtime, ctx.caller)
        .await
        .unwrap_or_default();
    let alias = agent_alias_for_caller(ctx.runtime, ctx.caller, mode)
        .await
        .map_err(RuntimeError::before_effect)?;
    let mut messages = Vec::new();
    if let Some(list) = need.get("messages").and_then(Value::as_array) {
        for message in list {
            let role = message
                .get("role")
                .and_then(|value| value.as_str())
                .unwrap_or("user");
            let content = message
                .get("content")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            if !content.trim().is_empty() && matches!(role, "system" | "user" | "assistant") {
                messages.push(ChatMessage {
                    role: role.to_owned(),
                    content: content.to_owned(),
                });
            }
        }
    }
    if messages.is_empty() {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "the model request has no text"
        )));
    }
    let native = inference_alias(&alias, mode).await.map_err(RuntimeError::before_effect)?;
    crate::gateway_chat::complete_on(&alias, &native, &messages)
        .await
        .map_err(|reason| RuntimeError::backend(anyhow::anyhow!(reason)))
}

async fn picker_model_string(runtime: &Runtime, caller: &VerifiedCaller) -> Option<String> {
    let mode = stored_chat_mode(runtime, caller).await.unwrap_or_default();
    let alias = agent_alias_for_caller(runtime, caller, mode).await.ok()?;
    let native = inference_alias(&alias, mode).await.ok()?;
    crate::gateway_chat::model_string_for_alias(&native)
        .await
        .ok()
        .flatten()
}

async fn stored_chat_mode(
    runtime: &Runtime,
    caller: &VerifiedCaller,
) -> Option<op_plugins::state_plugins::project::ChatMode> {
    let store = runtime.identity_store().clone();
    let session = caller.session_id.clone();
    let rows = tokio::task::spawn_blocking(move || {
        store.run_query(
            "?[document] := *chat_context_selection{session_id, document}, session_id = $session",
            Some(json!({"session": session})),
        )
    })
    .await
    .ok()?
    .ok()?;
    let document = rows.as_array()?.first()?.get("document")?.as_str()?;
    let selection: op_plugins::state_plugins::project::ChatContextSelection =
        serde_json::from_str(document).ok()?;
    Some(selection.mode)
}

pub(crate) fn is_checkpointed_chat_entry(plugin: &str, method: &str) -> bool {
    match plugin {
        "ctl_plane_chatbot" => method == "Chat",
        // Conversation creation/submission only capture input and issue a
        // designated-responder assignment. Pending generation has its own
        // narrow owner/context admission and ordinary tracked method receipt.
        "chat_response" => false,
        _ => false,
    }
}

pub(crate) fn supports(plugin: &str, method: &str) -> bool {
    match plugin {
        "chat_response" => matches!(
            method,
            "start_conversation"
                | "submit_turn"
                | "respond_to_user"
                | "request_clarification"
                | "cannot_perform"
                | "get_turn_response"
                | "list_conversations"
                | "get_conversation"
                | "list_pending_turns"
                | "get_pending_turn"
                | "generate_pending_turn"
                | "propose_pending_tool"
                | "get_pending_tool"
                | "approve_pending_tool"
                | "consume_pending_tool"
                | "claim_pending_turn"
                | "get_response_commit"
                | "record_pending_tool"
        ),
        "ctl_plane_chatbot" => matches!(
            method,
            "get_config"
                | "set_config"
                | "classify_significance"
                | "vectorize"
                | "query_context"
                | "list_episodes"
                | "get_episode"
                | "list_knowledge"
                | "get_doorbell"
                | "Chat"
        ),
        "model_registry" => matches!(
            method,
            "list_providers"
                | "list_models"
                | "refresh"
                | "set_model_profile"
                | "native_list_providers"
                | "maintain_credentials"
        ),
        "gemma_brain" => crate::runtime_workspace::supports_gemma_workspace(method),
        "large_language_model" => method == "stream_generate",
        "persona" => matches!(
            method,
            "get_identity"
                | "set_identity"
                | "authenticate"
                | "execute"
                | "list_triggers"
                | "set_trigger"
                | "delete_trigger"
        ),
        // The sealed schema declares each binary's commands; only those reach here.
        "ai_sdk" | "chat_sdk" | "jev" => true,
        "threetched" => true, // Parent admits only the manifest-pinned discovered command.
        _ => false,
    }
}

fn open_store(variable: &str, default: &str) -> Result<CozoGraphShuttle> {
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| default.into()));
    ensure!(
        path.is_absolute(),
        "{variable} must name a persistent absolute database path"
    );
    Ok(CozoGraphShuttle::new_persistent_private(path)?)
}

pub(super) async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(operation)
        .await
        .context("native chat owner worker failed")?
}
pub(super) fn decode<T: DeserializeOwned>(args: &Value) -> Result<T> {
    serde_json::from_value(args.clone()).context("invalid admitted chat arguments")
}
/// The method's own arguments into its typed input. Every caller parses before it does
/// anything, so a parse failure is a refusal before effect, not an unknown outcome.
fn decode_args<T: DeserializeOwned>(args: &Value) -> Result<T> {
    serde_json::from_value(args.clone()).map_err(|error| {
        RuntimeError::before_effect(
            anyhow::Error::new(error).context("invalid admitted chat arguments"),
        )
        .into()
    })
}
pub(super) fn private_scope(caller: &VerifiedCaller) -> StateScope {
    StateScope::Private {
        principal_id: caller.principal_id.clone(),
        session_id: caller.session_id.clone(),
    }
}
pub(crate) fn sealed_jev_source(
    ctx: &BackendContext<'_>,
) -> Result<op_plugins::state_plugins::sdk_cli::SdkCliState, RuntimeError> {
    let schema = sealed_schema(ctx, "jev").map_err(RuntimeError::before_effect)?;
    let example = schema
        .example
        .as_ref()
        .context("sealed jev discovery descriptor is absent")
        .map_err(RuntimeError::before_effect)?;
    let example = serde_json::to_value(example)
        .map_err(|error: serde_json::Error| RuntimeError::before_effect(error.into()))?;
    serde_json::from_value(example)
        .map_err(|error: serde_json::Error| RuntimeError::before_effect(error.into()))
}

fn rejected(result: Value, decision: &str) -> Value {
    let notice = format!("JEV rejected this answer ({decision}).");
    let mut shown = result;
    redact_generated_text(&mut shown, &notice);
    // `generateText`'s `output` is the generated output again (the
    // text, or the parsed structured output); its schema is open.
    if let Some(output) = shown.get_mut("output") {
        *output = Value::String(notice);
    }
    shown
}

enum CanvasCheck {
    /// The canvas renders from the catalog; carries the composites composed
    /// for this turn (empty when none were needed).
    Rendered(Vec<op_plugins::state_plugins::json_render::pending::PendingComposite>),
    /// Rejected `not_in_catalog`; the result already carries the notice.
    NotInCatalog,
}

/// Check the turn's canvas against json_render's sealed catalog. Components
/// the catalog lacks are composed by the model from catalog components; the
/// canvas is then expanded so the browser receives catalog components only.
/// A canvas that cannot be brought into the catalog is rejected
/// `not_in_catalog`. Any other canvas fault is left to the renderer.
async fn render_catalog(
    ctx: &BackendContext<'_>,
    plugin: &str,
    args: &Value,
    result: &mut Value,
) -> Result<CanvasCheck, RuntimeError> {
    use crate::chat_components as components;
    use op_plugins::state_plugins::json_render::chat_canvas::ChatCanvasValidator;
    let unchanged =
        || -> Result<CanvasCheck, RuntimeError> { Ok(CanvasCheck::Rendered(Vec::new())) };
    if plugin != "ai_sdk" || args.get("model").is_none() {
        return unchanged();
    }
    let Some(text) = result
        .get("text")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return unchanged();
    };
    let Some(spec) = components::turn_spec(&text) else {
        return unchanged();
    };
    let renderer = crate::catalog::Catalog::sealed_plugin(ctx.runtime.catalog_dir(), "json_render")
        .map_err(RuntimeError::before_effect)?;
    let validator = ChatCanvasValidator::from_pinned_schema_json(
        renderer
            .sealed_schema_json
            .as_deref()
            .context("sealed renderer bytes are absent")
            .map_err(RuntimeError::before_effect)?,
    )
    .map_err(RuntimeError::before_effect)?;
    let principal = ctx.caller.principal_id.as_str();
    let layer = components::layer_for(principal);
    let missing = components::missing_types(&validator, &layer, &spec);
    if missing.is_empty() && !components::uses_pending(&layer, &spec) {
        return unchanged();
    }
    let reject = |result: &mut Value| -> Result<CanvasCheck, RuntimeError> {
        *result = rejected(std::mem::take(result), components::NOT_IN_CATALOG);
        Ok(CanvasCheck::NotInCatalog)
    };
    let mut trial = layer.clone();
    let mut composed = Vec::new();
    if !missing.is_empty() {
        return reject(result);
    }
    let expanded = match components::expand(&spec, &trial) {
        Ok(expanded) => expanded,
        Err(_) => return reject(result),
    };
    if validator.validate_with_pending(&spec, &trial).is_err()
        || validator.validate(&expanded).is_err()
    {
        return reject(result);
    }
    let rendered = components::rewrite_text(&text, &expanded);
    if result.get("output").and_then(Value::as_str) == Some(text.as_str()) {
        result["output"] = Value::String(rendered.clone());
    }
    result["text"] = Value::String(rendered);
    Ok(CanvasCheck::Rendered(composed))
}

/// Replace every generated `text` with `notice` and clear reasoning text,
/// keeping the result's shape (its sealed output schema still holds).
fn redact_generated_text(value: &mut Value, notice: &str) {
    match value {
        Value::Object(fields) => {
            for (key, field) in fields.iter_mut() {
                match (key.as_str(), &field) {
                    ("text", Value::String(_)) => *field = Value::String(notice.to_owned()),
                    ("reasoningText", Value::String(_)) => *field = Value::String(String::new()),
                    _ => redact_generated_text(field, notice),
                }
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| redact_generated_text(item, notice)),
        _ => {}
    }
}

fn unchanged(ctx: &BackendContext<'_>, result: Value) -> BackendOutcome {
    BackendOutcome {
        result,
        state: BackendStateUpdate::Unchanged,
        scope: private_scope(ctx.caller),
        additional: Vec::new(),
        guard: None,
    }
}
fn observed(ctx: &BackendContext<'_>, result: Value, state: Value) -> BackendOutcome {
    BackendOutcome {
        result,
        state: BackendStateUpdate::Fields(state),
        scope: private_scope(ctx.caller),
        additional: Vec::new(),
        guard: None,
    }
}
fn merge_fields(target: &mut Value, source: Value) -> Result<()> {
    target
        .as_object_mut()
        .context("observation is not an object")?
        .extend(
            source
                .as_object()
                .context("observation fields are not an object")?
                .clone(),
        );
    Ok(())
}
fn sealed_schema(ctx: &BackendContext<'_>, plugin: &str) -> Result<op_state_store::PluginSchema> {
    let pinned = crate::sealed_schema_reader::read_manifest_pinned_schema_document(
        ctx.runtime.catalog_dir(),
        plugin,
    )?;
    ensure!(
        ctx.runtime
            .catalog()
            .plugin(plugin)
            .map(|entry| entry.schema_hash.as_str())
            == Some(pinned.schema_hash.as_str()),
        "sealed native dependency changed; reopen the runtime"
    );
    let schema = crate::sealed_schema_reader::read_manifest_pinned_plugin_schema(
        ctx.runtime.catalog_dir(),
        plugin,
    )?;
    ensure!(
        serde_json::to_value(&schema)? == serde_json::to_value(&pinned.schema)?,
        "sealed schema changed during admission"
    );
    Ok(schema)
}

fn original_payload(caller: &VerifiedCaller) -> Result<&str> {
    caller
        .sealed_identity
        .as_deref()
        .and_then(|identity| identity.strip_prefix(op_identity::sealed_id::INLINE_PREFIX))
        .context("original authored SID1 transport payload is absent")
}

pub(super) async fn offered_pending_operations(
    ctx: &BackendContext<'_>,
    responder: &VerifiedCaller,
    context: &op_plugins::state_plugins::project::ResolvedChatContext,
) -> Result<Vec<String>> {
    let owner_grants = ctx.runtime.current_grants(ctx.caller).await?;
    if context.mode == op_plugins::state_plugins::project::ChatMode::UiRender {
        return Ok(Vec::new());
    }
    let responder_grants = ctx.runtime.current_grants(responder).await?;
    let mut paths = Vec::new();
    for plugin in ctx.runtime.catalog().plugins() {
        if plugin.id == "chat_response" {
            continue;
        }
        let schema = sealed_schema(ctx, &plugin.id)?;
        for (name, method) in &schema.methods {
            if context.read_only && method.side_effect != op_state_store::SideEffect::Read {
                continue;
            }
            if method
                .required_capability
                .as_ref()
                .is_none_or(|capability| {
                    owner_grants.contains(capability) && responder_grants.contains(capability)
                })
            {
                paths.push(format!(
                    "plugins/{}/operations/{}/call",
                    _3tched_fs::namespace::encode_component(&plugin.id),
                    _3tched_fs::namespace::encode_component(name)
                ));
            }
        }
    }
    Ok(paths)
}

async fn visible_tools(
    ctx: &BackendContext<'_>,
) -> Result<Vec<op_plugins::state_plugins::common::llm_projection::LlmTool>> {
    let grants = ctx.runtime.current_grants(ctx.caller).await?;
    let mut tools = Vec::new();
    for plugin in ctx.runtime.catalog().plugins() {
        let schema = sealed_schema(ctx, &plugin.id)?;
        for declaration in schema.methods.values() {
            if declaration
                .required_capability
                .as_ref()
                .is_some_and(|cap| grants.contains(cap))
                && plugin.id != "mcp"
            {
                tools.push(op_plugins::state_plugins::common::llm_projection::LlmTool {
                    name: format!(
                        "/operations/{}/{}/call",
                        _3tched_fs::namespace::encode_component(&plugin.id),
                        _3tched_fs::namespace::encode_component(&declaration.name)
                    ),
                    description: format!("{}: {}", plugin.name, declaration.name),
                    parameters: serde_json::to_value(&declaration.args)?,
                    response_schema: serde_json::to_value(&declaration.returns)?,
                });
            }
        }
    }
    Ok(tools)
}

pub(super) fn doorbell(ctx: &BackendContext<'_>, plugin: &str) -> Result<Value> {
    let key = crate::runtime_mqtt::owner_key_for_claims(ctx.caller.claims())?;
    let root = op_plugins::canonical::plugin_path(plugin);
    let knowledge_paths: Vec<String> = ["knowledge", "knowledge_count", "knowledge_truncated"]
        .iter()
        .map(|child| format!("{root}/{child}"))
        .collect();
    Ok(
        json!({"owner_key": key, "topic": op_plugins::state_plugins::emqx::wake_topic(&key)?, "listener": "wss://10.0.0.2:8090/mqtt", "password_prefixes": ["sid1:", "oia1:"], "knowledge_paths": knowledge_paths}),
    )
}
#[cfg(test)]
mod argument_decode_tests {
    use super::*;
    #[test]
    fn argument_parse_failure_is_a_refusal_before_effect() {
        let error = decode_args::<registry::ListModelsInput>(&json!({"limit": "five hundred"}))
            .expect_err("a string limit cannot decode");
        let error = RuntimeError::from(error);
        assert!(!error.outcome_unknown());
        assert!(format!("{error:?}").contains("BeforeEffect"), "{error:?}");
        let parsed: registry::ListModelsInput = decode_args(&json!({"limit": 500})).unwrap();
        assert_eq!(parsed.limit, Some(500));
    }
}
