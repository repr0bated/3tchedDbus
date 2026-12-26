//! One chat turn (`chat_sdk.Turn`) through the ZeroClaw gateway's own
//! `/ws/chat`, as an ordinary gateway client (`zeroclaw-gateway-chat` D2.3–D2.5).
//!
//! The agent comes from the verified identity and the admitted mode; the
//! client never names one. The ZeroClaw session comes from the identity and
//! the chat id and mode. Only the new user message is sent. UI Render may
//! explicitly opt out with a single-use session removed on completion.
//! Each frame becomes a
//! typed AI SDK UI message stream part in the turn's live view
//! (`chat_stream`). The
//! gateway is reached on loopback only, with no token.
//!
//! JEV admits the user message before the gateway connection (D2.3 step 3).

pub(crate) mod forma;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use futures::{SinkExt, StreamExt};
use op_plugins::state_plugins::chat_sdk::{
    self, ClearMemoryInput, ClearMemoryOutput, TurnInput, TurnOutput, TurnStatus,
};
use serde_json::{Value, json};
use op_plugins::state_plugins::model_registry::{
    MAX_MODEL_ID_BYTES, MAX_MODELS_PER_PROVIDER, MAX_MODELS_RESPONSE_BYTES, MAX_PROVIDERS,
};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::{
    self, Message, client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig,
};
use uuid::Uuid;

use crate::chat_stream::TurnGuard;
use crate::core::BackendStateUpdate;
use crate::runtime::{BackendContext, BackendOutcome, RuntimeError};

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const WS_PROTOCOL: &str = "zeroclaw.v1";
/// A turn's ZeroClaw session is `op-` + UUIDv5(this, identity ‖ chat id).
const SESSION_NAMESPACE: Uuid = Uuid::from_u128(0xec746f66_3228_4424_b099_594d2a1ef59a);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// A pending generation's and a `reply`'s run time; one MCP tool call may
/// take 600 s. A chat turn runs for its own `max_seconds`.
const TURN_TIMEOUT: Duration = Duration::from_secs(chat_sdk::TURN_SECONDS_DEFAULT as u64);
const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
const MAX_FRAMES: usize = 100_000;
/// Bound on the answer a receipt carries.
const MAX_TEXT_BYTES: usize = 256 * 1024;
/// Bound on one tool input or output in the live view.
const MAX_TOOL_VALUE_BYTES: usize = 32 * 1024;
const MAX_LABEL_BYTES: usize = 256;
const MAX_ALIAS_BYTES: usize = 128;

// User-safe texts. ZeroClaw's own error messages can carry a provider's
// response body, so they never leave the bridge (Req 3.6).
const NOT_LOOPBACK: &str = "The chat gateway is not on loopback, so the message was not sent.";
const NO_AGENT: &str = "No agent is available for this mode, so the message was not sent.";
const UNAVAILABLE: &str = "The chat gateway is unavailable, so the message was not sent.";
const LOST: &str = "The connection to the chat gateway was lost.";
const INVALID_REPLY: &str = "The chat gateway sent a reply the bridge cannot read.";
const TIMED_OUT: &str = "The turn took too long and was stopped.";
const TOO_LONG: &str = "The answer exceeded the size limit and was stopped.";
const NOT_CLEARED: &str = "The chat gateway did not remove the chat's memory.";

/// The native gateway returns its masked configuration directly. Never log
/// the document or pass it through to callers.
pub(crate) async fn read_config_document() -> Result<Value> {
    bounded_gateway_json(config_request("")?).await
}

async fn bounded_gateway_json<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
) -> Result<T> {
    static READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let _permit = READS.try_acquire().context("gateway config reader busy")?;
    let mut response = request.send().await.context("chat gateway is unreachable")?;
    ensure!(response.status() == reqwest::StatusCode::OK, "gateway read refused");
    ensure!(
        response.content_length().unwrap_or(0) <= MAX_MODELS_RESPONSE_BYTES as u64,
        "gateway response too large"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(chunk.len() <= MAX_MODELS_RESPONSE_BYTES - bytes.len(), "gateway response too large");
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).context("invalid gateway response")
}

fn config_request(suffix: &str) -> Result<reqwest::RequestBuilder> {
    let gateway = op_plugins::state_plugins::threetched::gateway_addr()?;
    let client = HTTP.as_ref().map_err(|_| anyhow!("gateway HTTP client unavailable"))?;
    Ok(client.get(format!("http://{gateway}/api/config{suffix}")))
}

#[derive(serde::Deserialize)]
pub(super) struct ProviderSection {
    section: String,
    pub items: Vec<op_plugins::state_plugins::threetched::PickerProvider>,
    pub help: String,
}

/// The native configuration screen's provider picker, including its labels,
/// help and setup badges. No local registry or profile enumeration.
pub(super) async fn catalog_providers() -> Result<ProviderSection> {
    let section: ProviderSection = bounded_gateway_json(config_request("/sections/providers.models")?).await
        .map_err(|_| anyhow!("invalid ZeroClaw provider picker"))?;
    ensure!(section.section == "providers.models", "unexpected ZeroClaw section");
    ensure!(section.items.len() <= MAX_PROVIDERS, "too many gateway providers");
    ensure!(section.items.iter().all(|p| p.key.len() <= MAX_LABEL_BYTES
        && p.label.len() <= MAX_LABEL_BYTES), "invalid gateway provider label");
    Ok(section)
}

pub(super) async fn catalog_models(provider: &str) -> Result<op_plugins::state_plugins::threetched::PickerModelsOutput> {
    #[derive(serde::Deserialize)]
    struct Models {
        model_provider: String,
        models: Vec<String>,
        live: bool,
    }

    // Just as in ZeroClaw's config editor, query by provider type, not an
    // agent alias. An empty non-live catalog still permits manual ID entry.
    let request = config_request("/catalog/models")?.query(&[("provider", provider)]);
    let result: Models = bounded_gateway_json(request).await.context("invalid ZeroClaw model catalog")?;
    ensure!(result.model_provider == provider, "ZeroClaw returned a different provider");
    ensure!(result.models.len() <= MAX_MODELS_PER_PROVIDER, "too many gateway models");
    ensure!(result.models.iter().all(|id| id.len() <= MAX_MODEL_ID_BYTES), "gateway model ID too long");
    Ok(op_plugins::state_plugins::threetched::PickerModelsOutput {
        provider: result.model_provider,
        models: result.models,
        live: result.live,
    })
}

static HTTP: LazyLock<Result<reqwest::Client, String>> = LazyLock::new(|| {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|error| error.to_string())
});

/// `chat_sdk.Turn`: one user message to the caller's own agent.
pub(crate) async fn turn(
    ctx: &BackendContext<'_>,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let mut input: TurnInput = serde_json::from_value(args.clone()).map_err(|error| {
        RuntimeError::before_effect(
            anyhow::Error::new(error).context("invalid chat turn arguments"),
        )
    })?;
    input.keep_memory = input.mode.keeps_thread(args.get("keep_memory").and_then(Value::as_bool));
    let chat = chat_uuid(&input.chat_id)
        .ok_or_else(|| RuntimeError::before_effect(anyhow!("chat_id is not a hyphenated UUID")))?;
    if !(chat_sdk::TURN_SECONDS_MIN..=chat_sdk::TURN_SECONDS_MAX).contains(&input.max_seconds) {
        return Err(RuntimeError::before_effect(anyhow!(
            "max_seconds is not between {} and {}",
            chat_sdk::TURN_SECONDS_MIN,
            chat_sdk::TURN_SECONDS_MAX
        )));
    }
    let limit = Duration::from_secs(u64::from(input.max_seconds));
    ctx.runtime
        .authorize_nested(ctx.caller, chat_sdk::PLUGIN_NAME, chat_sdk::TURN_METHOD)
        .await?;
    // The mode arrives with the request, so it is admitted here before it
    // chooses the agent. The sled's personal filter reads this admitted mode
    // (`chat_mode_policy::personal_chat_turn`).
    let (allowed, _) = crate::runtime_workspace::project::allowed_modes(ctx)
        .await
        .map_err(RuntimeError::before_effect)?;
    if !allowed.contains(&input.mode) {
        return Err(RuntimeError::before_effect(anyhow!(
            "chat mode is not admitted for this identity"
        )));
    }
    // A turn in another chat ends this session's open chat; this one's idle
    // clock restarts (`chat_end`).
    crate::chat_end::activity(ctx.runtime, ctx.caller, &input.chat_id);
    // The turn's options travel with its live state: how long it may run, and
    // whether its tool calls may search vectors (`identity_mcp`).
    let live = crate::chat_stream::open_turn(ctx.operation_id, limit, input.semantic_search);
    let mut progress = Progress::default();
    let mut fresh_session = None;
    let mut answering_agent = None;
    let end = match target(ctx, &input, chat).await {
        Err(reason) => End::Failed(reason.into()),
        Ok((gateway, agent, session)) => {
            if !input.keep_memory {
                fresh_session = Some((gateway, session.clone()));
            }
            let outcome = match crate::jev::admit(ctx, "user message", &input.message).await {
                Ok(crate::jev::Verdict::Admit) => {
                    ctx.caller
                        .authority
                        .revalidate()
                        .await
                        .map_err(RuntimeError::before_effect)?;
                    live.bind_gateway(&session, &agent);
                    let _exchange = forma::chat(&agent, input.mode, ctx.operation_id);
                    // The gateway receives text, not the browser's mode. Give the
                    // generator the receipt contract before it chooses its tools.
                    let render_request;
                    let message = if input.mode == op_plugins::state_plugins::project::ChatMode::UiRender {
                        render_request = format!("{LIBRARY_RENDER_PROMPT}\n\n{RENDER_RULES}\n\n{}", input.message);
                        render_request.as_str()
                    } else {
                        input.message.as_str()
                    };
                    let end = converse(
                        gateway,
                        &agent,
                        &session,
                        message,
                        &live,
                        &mut progress,
                        limit,
                    )
                    .await;
                    // A render turn that ends on a shell fence never drew anything.
                    // The fence is text: shell is not a tool, so the model stops
                    // waiting for output that will not come. Ask once for the spec.
                    if input.mode == op_plugins::state_plugins::project::ChatMode::UiRender
                        && shell_fence_without_spec(answer_text(&progress, &end))
                    {
                        tracing::info!("ui render stopped on a shell fence; asking for the spec");
                        converse(
                            gateway,
                            &agent,
                            &session,
                            SPEC_RETRY,
                            &live,
                            &mut progress,
                            limit,
                        )
                        .await
                    } else {
                        end
                    }
                }
                Ok(crate::jev::Verdict::Refuse(reason)) => End::Refused(reason),
                Err(_) => End::Refused("judgment unavailable".into()),
            };
            answering_agent = Some(agent);
            outcome
        }
    };
    // A turn without kept memory leaves nothing behind in the gateway.
    if let Some((gateway, session)) = fresh_session
        && let Err(error) = delete_session(gateway, &session).await
    {
        tracing::warn!(
            error = %format!("{error:#}"),
            "the turn's own gateway session was not removed"
        );
    }
    let mut output = progress.finish(end, &live);
    // The turn returns what the tracker ran for it: the record of each tracked
    // call and, for a complete answer, the canvas drawn from their results.
    let calls = live.calls();
    output.tracked = calls.iter().map(|call| call.record.clone()).collect();
    if output.status == TurnStatus::Complete {
        let validator = canvas_validator(ctx);
        output.view = crate::turn_view::build(&output.text, &calls, validator.as_ref());
        if output.view.is_none() && output.text.trim().is_empty() {
            match tracked_summary(&output.tracked) {
                // The model wrote nothing, but its calls ran: the human still
                // sees what each one came to, by receipt reference.
                Some(summary) => output.text = summary,
                None => {
                    output.status = TurnStatus::Error;
                    output.text = "The model returned neither text nor a canvas.".into();
                }
            }
        }
        if output.status == TurnStatus::Complete
            && input.mode == op_plugins::state_plugins::project::ChatMode::ControlPlane
        {
            ctx.runtime.chat()
                .record_gateway_turn(ctx, &chat.to_string(), &input.message, &output.text,
                    answering_agent.as_deref().context("completed turn has no gateway agent")?)
                .await
                .map_err(RuntimeError::unknown)?;
        }
    }
    Ok(BackendOutcome {
        result: serde_json::to_value(output)?,
        state: BackendStateUpdate::Unchanged,
        scope: ctx.caller.private_scope(),
        additional: Vec::new(),
        guard: None,
    })
}

/// A visible answer built only from the turn's own receipts, for a model
/// that returned no text: each tool, what its receipt says, and the
/// receipt reference. It names no payload, so nothing private is repeated.
fn tracked_summary(tracked: &[op_plugins::state_plugins::chat_sdk::TrackedCall]) -> Option<String> {
    if tracked.is_empty() {
        return None;
    }
    let lines = tracked.iter().map(|call| {
        let meaning = match call.outcome.as_str() {
            "completed" => "accepted (not a health check)",
            "confirmation_pending" => "waiting for your confirmation",
            "outcome_unknown" => "outcome unknown; check before trying again",
            _ => "refused",
        };
        format!("- {}: {meaning} (receipt {})", call.tool, call.operation_id)
    });
    Some(format!(
        "The model gave no answer. These requests ran:\n{}",
        lines.collect::<Vec<_>>().join("\n")
    ))
}

#[cfg(test)]
mod tracked_summary_tests {
    use op_plugins::state_plugins::chat_sdk::TrackedCall;

    #[test]
    fn a_silent_model_still_gets_a_visible_receipt_summary() {
        assert!(super::tracked_summary(&[]).is_none());
        let call = |tool: &str, outcome: &str| TrackedCall {
            operation_id: format!("op-{tool}"),
            tool: tool.into(),
            outcome: outcome.into(),
            event_hash: "h".into(),
        };
        let text = super::tracked_summary(&[
            call("service.run", "confirmation_pending"),
            call("service.inspect", "completed"),
            call("service.shutdown", "outcome_unknown"),
        ])
        .unwrap();
        assert!(text.contains("service.run: waiting for your confirmation (receipt op-service.run)"));
        assert!(text.contains("service.inspect: accepted (not a health check)"));
        assert!(text.contains("outcome unknown"));
    }
}

/// One live config property. The body is not logged. `None` when the path is absent.
pub(crate) async fn read_config_prop(path: &str) -> Result<Option<Value>> {
    ensure!(
        !path.is_empty() && !path.contains(".."),
        "config path is not a property"
    );
    let gateway = op_plugins::state_plugins::threetched::gateway_addr()?;
    let client = HTTP
        .as_ref()
        .map_err(|error| anyhow!("gateway HTTP client: {error}"))?;
    let response = client
        .get(format!("http://{gateway}/api/config/prop"))
        .query(&[("path", path)])
        .send()
        .await
        .context("chat gateway is unreachable")?;
    match response.status().as_u16() {
        200 => Ok(Some(
            response
                .json()
                .await
                .context("chat gateway config was not JSON")?,
        )),
        404 => Ok(None),
        401 | 403 => {
            bail!("chat gateway requires pairing; chat needs [gateway] require_pairing = false")
        }
        status => bail!("chat gateway config read returned HTTP {status}"),
    }
}

/// One completion for `generate_pending_turn`. Each message keeps its role and
/// content. The assistant text comes back. This does not open a UI stream and
/// does not send `Authorization` or `THREETCHED_RUNTIME_TOKEN`. The session is
/// new, so the gateway does not mix this turn with a stored chat.
pub(crate) async fn complete(
    agent: &str,
    messages: &[op_plugins::state_plugins::chat_response_methods::ChatMessage],
) -> Result<String, String> {
    if messages.is_empty() || !is_alias(agent) {
        return Err(NO_AGENT.into());
    }
    let wire: Vec<Value> = messages
        .iter()
        .map(|message| json!({ "role": message.role, "content": message.content }))
        .collect();
    let gateway = op_plugins::state_plugins::threetched::gateway_addr()
        .map_err(|_| NOT_LOOPBACK.to_string())?;
    let session = format!("op-{}", Uuid::new_v4());
    let _exchange = forma::exclude(agent);
    match complete_exchange(gateway, agent, &session, &wire).await {
        End::Done(done) => {
            let text = if done.full_response.is_empty() {
                String::new()
            } else {
                done.full_response
            };
            if text.is_empty() {
                Err(INVALID_REPLY.into())
            } else {
                Ok(text)
            }
        }
        End::Failed(reason) | End::Refused(reason) => Err(reason),
        End::Aborted => Err(LOST.into()),
    }
}

/// One model reply on the loopback gateway, with no token and no second
/// provider client. The session is the same identity-and-chat id `chat_sdk.Turn`
/// uses. The returned text is the gateway's `full_response`, or the chunks
/// when that field is empty. This path writes a UI stream; pending generation
/// does not use it.
pub(crate) async fn reply(
    agent: &str,
    identity: &str,
    chat_id: &str,
    context: &op_plugins::state_plugins::project::ResolvedChatContext,
    message: &str,
) -> Result<String, String> {
    if !is_alias(agent) {
        return Err(NO_AGENT.into());
    }
    let gateway = op_plugins::state_plugins::threetched::gateway_addr()
        .map_err(|_| NOT_LOOPBACK.to_string())?;
    let live = crate::chat_stream::open(Uuid::new_v4());
    let mut progress = Progress::default();
    let chat = chat_uuid(chat_id)
        .unwrap_or_else(|| Uuid::new_v5(&SESSION_NAMESPACE, chat_id.as_bytes()));
    let session = retained_session(identity, chat, context.mode);
    let _exchange = forma::exclude(agent);
    let outcome = converse(
        gateway,
        agent,
        &session,
        message,
        &live,
        &mut progress,
        TURN_TIMEOUT,
    )
    .await;
    match outcome {
        End::Done(done) => {
            let text = if done.full_response.is_empty() {
                progress.text
            } else {
                done.full_response
            };
            if text.is_empty() {
                Err(INVALID_REPLY.into())
            } else {
                Ok(text)
            }
        }
        End::Failed(reason) | End::Refused(reason) => Err(reason),
        End::Aborted => Err(LOST.into()),
    }
}

/// The model string the picker stored for this agent: `agents.<alias>.model_provider`
/// names the profile, and `providers.models.<profile>.model` is the string the
/// backend uses. Absent when the picker has not bound one.
pub(crate) async fn model_string_for_alias(alias: &str) -> Result<Option<String>> {
    ensure!(
        !alias.is_empty()
            && alias
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
        "agent alias is not a config key"
    );
    let document = read_config_document().await?;
    let Some(provider) = leaf_str(document.pointer(&format!("/agents/{alias}/model_provider")))
    else {
        return Ok(None);
    };
    let Some((family, name)) = provider.split_once('.') else {
        return Ok(None);
    };
    if family.is_empty()
        || name.is_empty()
        || name.contains('.')
        || family.contains('/')
        || name.contains('/')
    {
        return Ok(None);
    }
    Ok(leaf_str(document.pointer(&format!(
        "/providers/models/{family}/{name}/model"
    ))))
}

fn leaf_str(value: Option<&Value>) -> Option<String> {
    let value = value?;
    let text = value
        .as_str()
        .or_else(|| value.get("value").and_then(Value::as_str))?;
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_owned())
    }
}

/// Whether the gateway's live config has `agents.<alias>`. `GET
/// /api/config/prop` answers leaf properties only, so this asks for the
/// entry's `model_provider`, which every agent entry has.
pub(crate) async fn agent_exists(alias: &str) -> Result<bool> {
    ensure!(is_alias(alias), "agent alias is not a config key");
    let gateway = op_plugins::state_plugins::threetched::gateway_addr()?;
    let client = HTTP
        .as_ref()
        .map_err(|error| anyhow!("gateway HTTP client: {error}"))?;
    let response = client
        .get(format!("http://{gateway}/api/config/prop"))
        .query(&[("path", format!("agents.{alias}.model_provider"))])
        .send()
        .await
        .context("chat gateway is unreachable")?;
    match response.status().as_u16() {
        200 => Ok(true),
        404 => Ok(false),
        401 | 403 => {
            bail!("chat gateway requires pairing; chat needs [gateway] require_pairing = false")
        }
        status => bail!("chat gateway config read returned HTTP {status}"),
    }
}

/// The sealed chat canvas rules. `None` when the renderer is not sealed here;
/// the turn then draws only its tracked calls, never the model's drawing.
fn canvas_validator(
    ctx: &BackendContext<'_>,
) -> Option<op_plugins::state_plugins::json_render::chat_canvas::ChatCanvasValidator> {
    let renderer =
        crate::catalog::Catalog::sealed_plugin(ctx.runtime.catalog_dir(), "json_render").ok()?;
    op_plugins::state_plugins::json_render::chat_canvas::ChatCanvasValidator::from_pinned_schema_json(
        renderer.sealed_schema_json.as_deref()?,
    )
    .map_err(|error| tracing::warn!(error = %format!("{error:#}"), "chat canvas rules unavailable"))
    .ok()
}

/// The loopback gateway, the agent for this identity and mode, and the
/// chat's session.
async fn target(
    ctx: &BackendContext<'_>,
    input: &TurnInput,
    chat: Uuid,
) -> Result<(SocketAddr, String, String), &'static str> {
    let gateway = op_plugins::state_plugins::threetched::gateway_addr().map_err(|error| {
        tracing::error!(
            error = %format!("{error:#}"),
            endpoint = %std::env::var("THREETCHED_RUNTIME_ENDPOINT").unwrap_or_default(),
            "chat turn refused: the gateway endpoint is not a loopback origin"
        );
        NOT_LOOPBACK
    })?;
    let agent = crate::runtime_chat::chat_agent_alias(ctx, input.mode)
        .await
        .map_err(|error| {
            tracing::warn!(error = %format!("{error:#}"), mode = ?input.mode, "chat turn has no agent");
            NO_AGENT
        })?;
    if !is_alias(&agent)
        || !crate::identity_mcp::admits_requester(ctx.runtime, &agent, ctx.caller).await
    {
        tracing::warn!(mode = ?input.mode, "chat agent is not bound to this requester");
        return Err(NO_AGENT);
    }
    let session = if input.keep_memory {
        retained_session(&ctx.caller.principal_id, chat, input.mode)
    } else {
        turn_session_id(&ctx.caller.principal_id, chat, ctx.operation_id)
    };
    Ok((gateway, agent, session))
}

/// Check the live agent policy and the gateway's registered tools before sending
/// any message, including a render retry on a newly opened WebSocket.
async fn verify_chat_tools(gateway: SocketAddr, alias: &str) -> Result<()> {
    let document = read_config_document().await?;
    let agent = &document["agents"][alias];
    let profile = &document["risk_profiles"]["identity_mcp_only"];
    let bundle = format!("id_{alias}");
    ensure!(
        agent["enabled"] == true
            && agent["risk_profile"] == "identity_mcp_only"
            && agent["skill_bundles"] == json!([])
            && agent["mcp_bundles"] == json!([&bundle])
            && profile["allowed_tools"] == json!(["__opdbus_no_builtin__"]),
        "chat agent has an unsafe tool profile"
    );
    ensure!(
        document["mcp"]["enabled"] == true
            && document["mcp_bundles"][bundle.as_str()]["servers"] == json!([&bundle]),
        "chat agent has a foreign MCP bundle"
    );
    let servers = document["mcp"]["servers"].as_array().context("missing MCP servers")?;
    let mut matching = servers.iter().filter(|server| server["name"] == bundle.as_str());
    let server = matching.next().context("missing identity MCP server")?;
    let addr = crate::identity_mcp::listen_addr()?;
    ensure!(
        matching.next().is_none()
            && server["transport"] == "http"
            && server["url"] == format!("http://{addr}/identity-mcp/{alias}"),
        "chat agent has a foreign MCP endpoint"
    );
    let http = HTTP.as_ref().map_err(|_| anyhow!("gateway HTTP client unavailable"))?;
    // The pinned gateway filters native tools by the literal allowed_tools
    // list, then registers skills separately. An empty bundle list still
    // allows workspace and plugin skills. This endpoint uses the same skill
    // resolver as the WebSocket agent.
    let skills: Value = bounded_gateway_json(
        http.get(format!("http://{gateway}/api/agents/{alias}/skills"))
    ).await?;
    ensure!(
        skills["agent"] == alias && skills["skills"] == json!([]),
        "chat agent loads skills outside its identity MCP bundle"
    );
    // /api/tools is a startup registry, with a default-registry fallback.
    // It can reject an unsafe inventory but cannot prove the live policy.
    let tools: Value = bounded_gateway_json(
        http.get(format!("http://{gateway}/api/tools")).query(&[("agent", alias)])
    ).await?;
    let prefix = format!("{bundle}__");
    let deferred = document["mcp"]["deferred_loading"] == true;
    ensure!(
        tools["tools"].as_array().context("missing gateway tool list")?.iter().all(|tool|
            tool["name"].as_str().is_some_and(|name|
                name.starts_with(&prefix) || (deferred && name == "tool_search"))),
        "chat agent offers a tool outside its identity MCP bundle"
    );
    Ok(())
}

/// `chat_sdk.ClearMemory`: remove the chat's kept ZeroClaw session. A turn
/// that is running in it is stopped by the gateway.
pub(crate) async fn clear_memory(
    ctx: &BackendContext<'_>,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let input: ClearMemoryInput = serde_json::from_value(args.clone()).map_err(|error| {
        RuntimeError::before_effect(
            anyhow::Error::new(error).context("invalid clear memory arguments"),
        )
    })?;
    let chat = chat_uuid(&input.chat_id)
        .ok_or_else(|| RuntimeError::before_effect(anyhow!("chat_id is not a hyphenated UUID")))?;
    ctx.runtime
        .authorize_nested(ctx.caller, chat_sdk::PLUGIN_NAME, chat_sdk::CLEAR_MEMORY_METHOD)
        .await?;
    let gateway = op_plugins::state_plugins::threetched::gateway_addr()
        .map_err(|_| RuntimeError::before_effect(anyhow!(NOT_LOOPBACK)))?;
    // Clear the former unpartitioned session too, but never read it: it
    // could contain a Personal turn retained by an older client.
    let identity = &ctx.caller.principal_id;
    let mut cleared = delete_session(gateway, &session_id(identity, chat))
        .await.map_err(RuntimeError::unknown)?;
    for mode in crate::chat_mode_policy::ALL_MODES {
        cleared |= delete_session(gateway, &retained_session(identity, chat, mode))
            .await.map_err(|error| {
                tracing::warn!(%error, "chat memory was not cleared");
                RuntimeError::unknown(anyhow!(NOT_CLEARED))
            })?;
    }
    let history = ctx.runtime.chat().clear_gateway_history(ctx, &chat.to_string())
        .await.map_err(RuntimeError::unknown)?;
    Ok(BackendOutcome {
        result: serde_json::to_value(ClearMemoryOutput { cleared: cleared || history })?,
        state: BackendStateUpdate::Unchanged,
        scope: ctx.caller.private_scope(),
        additional: Vec::new(),
        guard: None,
    })
}

/// Remove one gateway session (`DELETE /api/sessions/<id>`, loopback, no
/// token). `true`: removed. `false`: the gateway holds no such session.
async fn delete_session(gateway: SocketAddr, session: &str) -> Result<bool> {
    ensure!(is_session(session), "not a bridge session id");
    let client = HTTP
        .as_ref()
        .map_err(|error| anyhow!("gateway HTTP client: {error}"))?;
    let response = client
        .delete(format!("http://{gateway}/api/sessions/{session}"))
        .send()
        .await
        .context("chat gateway is unreachable")?;
    match response.status().as_u16() {
        200 => {
            let body: Value = response.json().await.context("gateway reply was not JSON")?;
            ensure!(body["deleted"] == true, "gateway did not confirm the removal");
            Ok(true)
        }
        // Not found, or the gateway keeps no sessions at all: either way it
        // holds nothing for this chat.
        404 => Ok(false),
        401 | 403 => {
            bail!("chat gateway requires pairing; chat needs [gateway] require_pairing = false")
        }
        status => bail!("chat gateway session removal returned HTTP {status}"),
    }
}

/// A bridge session id: `op-` and a hyphenated UUID, nothing else in a URL.
fn is_session(session: &str) -> bool {
    session
        .strip_prefix("op-")
        .and_then(chat_uuid)
        .is_some()
}

/// Agent aliases are config keys; nothing else is put in a gateway URL.
fn is_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= MAX_ALIAS_BYTES
        && alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// A hyphenated UUID only, so each chat has exactly one spelling.
fn chat_uuid(text: &str) -> Option<Uuid> {
    (text.len() == uuid::fmt::Hyphenated::LENGTH)
        .then(|| Uuid::try_parse(text).ok())
        .flatten()
}

/// A reused chat UUID must not transfer history to another mode or agent.
fn retained_session(
    identity: &str,
    chat: Uuid,
    mode: op_plugins::state_plugins::project::ChatMode,
) -> String {
    let partition = serde_json::to_vec(&mode).expect("chat mode is a wire string");
    session_id(identity, Uuid::new_v5(&chat, &partition))
}

/// `op-` + UUIDv5 over the identity id, then the chat's canonical UUID (fixed
/// length, so the pair has one reading). Derived on every turn, never stored.
fn session_id(identity: &str, chat: Uuid) -> String {
    let mut name = Vec::with_capacity(identity.len() + uuid::fmt::Hyphenated::LENGTH);
    name.extend_from_slice(identity.as_bytes());
    name.extend_from_slice(
        chat.hyphenated()
            .encode_lower(&mut Uuid::encode_buffer())
            .as_bytes(),
    );
    format!("op-{}", Uuid::new_v5(&SESSION_NAMESPACE, &name))
}

/// A turn's own session when it keeps no memory: `op-` + UUIDv5 over the
/// identity id, the chat's UUID and the turn's operation id.
fn turn_session_id(identity: &str, chat: Uuid, operation: Uuid) -> String {
    let mut name = Vec::with_capacity(identity.len() + 2 * uuid::fmt::Hyphenated::LENGTH);
    name.extend_from_slice(identity.as_bytes());
    for id in [chat, operation] {
        name.extend_from_slice(id.hyphenated().encode_lower(&mut Uuid::encode_buffer()).as_bytes());
    }
    format!("op-{}", Uuid::new_v5(&SESSION_NAMESPACE, &name))
}

/// Same `/ws/chat` frames as a turn, without a live view and without an
/// authorization header.
async fn complete_exchange(
    gateway: SocketAddr,
    agent: &str,
    session: &str,
    messages: &[Value],
) -> End {
    let deadline = Instant::now() + TURN_TIMEOUT;
    let Ok(mut request) =
        format!("ws://{gateway}/ws/chat?agent={agent}&session_id={session}").into_client_request()
    else {
        return End::Failed(UNAVAILABLE.into());
    };
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(WS_PROTOCOL),
    );
    let config = WebSocketConfig {
        max_message_size: Some(MAX_FRAME_BYTES),
        max_frame_size: Some(MAX_FRAME_BYTES),
        ..Default::default()
    };
    let connected = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_tungstenite::connect_async_with_config(request, Some(config), false),
    )
    .await;
    let (mut socket, response) = match connected {
        Ok(Ok(connected)) => connected,
        Ok(Err(error)) => return End::Failed(handshake_failure(agent, &error).into()),
        Err(_) => {
            tracing::warn!(agent, "pending generation handshake timed out");
            return End::Failed(UNAVAILABLE.into());
        }
    };
    let protocol = response
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|value| value.to_str().ok());
    let end = if protocol == Some(WS_PROTOCOL) {
        quiet_exchange(&mut socket, session, messages, deadline).await
    } else {
        End::Failed(INVALID_REPLY.into())
    };
    let _ = tokio::time::timeout(Duration::from_secs(1), socket.close(None)).await;
    end
}

async fn quiet_exchange(
    socket: &mut Socket,
    session: &str,
    messages: &[Value],
    deadline: Instant,
) -> End {
    match quiet_frame(socket, deadline).await {
        Ok(frame) if frame["type"] == "session_start" && frame["session_id"] == session => {}
        Ok(_) => return End::Failed(INVALID_REPLY.into()),
        Err(end) => return end,
    }
    let Ok(content) = serde_json::to_string(messages) else {
        return End::Failed(INVALID_REPLY.into());
    };
    if let Err(end) = quiet_send(
        socket,
        json!({ "type": "message", "content": content }),
        deadline,
    )
    .await
    {
        return end;
    }
    let mut frames = 0usize;
    let mut text = String::new();
    loop {
        let frame = match quiet_frame(socket, deadline).await {
            Ok(frame) => frame,
            Err(end) => return end,
        };
        frames += 1;
        if frames > MAX_FRAMES {
            return End::Failed(INVALID_REPLY.into());
        }
        match frame["type"].as_str().unwrap_or_default() {
            "chunk" => {
                let Some(delta) = frame["content"].as_str() else {
                    return End::Failed(INVALID_REPLY.into());
                };
                if text.len() + delta.len() > MAX_TEXT_BYTES {
                    return End::Failed(TOO_LONG.into());
                }
                text.push_str(delta);
            }
            "done" => {
                let full = frame["full_response"].as_str().unwrap_or_default();
                return End::Done(Done {
                    full_response: if full.is_empty() {
                        text
                    } else {
                        full.to_owned()
                    },
                    model: label(&frame["model"]).unwrap_or_default(),
                    provider: label(&frame["provider"]).unwrap_or_default(),
                    input_tokens: frame["input_tokens"].as_u64().unwrap_or(0),
                    output_tokens: frame["output_tokens"].as_u64().unwrap_or(0),
                });
            }
            "error" => return End::Failed(UNAVAILABLE.into()),
            "approval_request" => return End::Failed(UNAVAILABLE.into()),
            _ => {}
        }
    }
}

async fn quiet_frame(socket: &mut Socket, deadline: Instant) -> Result<Value, End> {
    loop {
        let message = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return Err(End::Failed(TIMED_OUT.into())),
            message = socket.next() => message,
        };
        match message {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(&text).map_err(|_| End::Failed(INVALID_REPLY.into()));
            }
            Some(Ok(Message::Close(_))) | None => return Err(End::Failed(LOST.into())),
            Some(Ok(_)) => {}
            Some(Err(error)) => {
                tracing::warn!(error = %error, "pending generation connection failed");
                return Err(End::Failed(LOST.into()));
            }
        }
    }
}

async fn quiet_send(socket: &mut Socket, frame: Value, deadline: Instant) -> Result<(), End> {
    tokio::select! {
        _ = tokio::time::sleep_until(deadline) => Err(End::Failed(TIMED_OUT.into())),
        sent = socket.send(Message::Text(frame.to_string())) => sent.map_err(|error| {
            tracing::warn!(error = %error, "pending generation send failed");
            End::Failed(LOST.into())
        }),
    }
}

async fn converse(
    gateway: SocketAddr,
    agent: &str,
    session: &str,
    message: &str,
    live: &TurnGuard,
    progress: &mut Progress,
    limit: Duration,
) -> End {
    let deadline = Instant::now() + limit;
    let Ok(mut request) =
        format!("ws://{gateway}/ws/chat?agent={agent}&session_id={session}").into_client_request()
    else {
        return End::Failed(UNAVAILABLE.into());
    };
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(WS_PROTOCOL),
    );
    let config = WebSocketConfig {
        max_message_size: Some(MAX_FRAME_BYTES),
        max_frame_size: Some(MAX_FRAME_BYTES),
        ..Default::default()
    };
    let connect = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_tungstenite::connect_async_with_config(request, Some(config), false),
    );
    let (mut socket, response) = tokio::select! {
        _ = live.cancelled() => return End::Aborted,
        connected = connect => match connected {
            Ok(Ok(connected)) => connected,
            Ok(Err(error)) => return End::Failed(handshake_failure(agent, &error).into()),
            Err(_) => {
                tracing::warn!(agent, "chat gateway handshake timed out");
                return End::Failed(UNAVAILABLE.into());
            }
        },
    };
    let protocol = response
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|value| value.to_str().ok());
    let end = if protocol == Some(WS_PROTOCOL) {
        exchange(&mut socket, gateway, agent, session, message, live, progress, deadline).await
    } else {
        End::Failed(INVALID_REPLY.into())
    };
    // Closing ends ZeroClaw's turn if it still runs (a cancel or a fault).
    let _ = tokio::time::timeout(Duration::from_secs(1), socket.close(None)).await;
    end
}

async fn exchange(
    socket: &mut Socket,
    gateway: SocketAddr,
    agent: &str,
    session: &str,
    message: &str,
    live: &TurnGuard,
    progress: &mut Progress,
    deadline: Instant,
) -> End {
    match next_frame(socket, live, deadline).await {
        Ok(frame) if frame["type"] == "session_start" && frame["session_id"] == session => {}
        Ok(_) => return End::Failed(INVALID_REPLY.into()),
        Err(end) => return end,
    }
    if let Err(error) = verify_chat_tools(gateway, agent).await {
        tracing::warn!(%error, agent, "chat tool policy refused the message");
        return End::Failed(NO_AGENT.into());
    }
    if let Err(end) = send(
        socket,
        json!({ "type": "message", "content": message }),
        live,
        deadline,
    )
    .await
    {
        return end;
    }
    let mut frames = 0usize;
    loop {
        let frame = match next_frame(socket, live, deadline).await {
            Ok(frame) => frame,
            Err(end) => return end,
        };
        frames += 1;
        if frames > MAX_FRAMES {
            return End::Failed(INVALID_REPLY.into());
        }
        match progress.frame(&frame) {
            Step::Part(part) => {
                if let Some(part) = part {
                    live.push(part);
                }
            }
            Step::Deny { request_id, reason } => {
                // Identity agents auto-approve their own tools (Req 2.3), so a
                // request means a misconfigured agent: deny it, end the turn.
                let deny = json!({ "type": "approval_response", "request_id": request_id, "decision": "deny" });
                let _ = send(socket, deny, live, deadline).await;
                return End::Failed(reason);
            }
            Step::End(end) => return end,
        }
    }
}

async fn next_frame(
    socket: &mut Socket,
    live: &TurnGuard,
    deadline: Instant,
) -> Result<Value, End> {
    loop {
        let message = tokio::select! {
            _ = live.cancelled() => return Err(End::Aborted),
            _ = tokio::time::sleep_until(deadline) => return Err(End::Failed(TIMED_OUT.into())),
            message = socket.next() => message,
        };
        match message {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(&text).map_err(|_| End::Failed(INVALID_REPLY.into()));
            }
            Some(Ok(Message::Close(_))) | None => return Err(End::Failed(LOST.into())),
            // Pings are answered by the socket; binary frames carry nothing here.
            Some(Ok(_)) => {}
            Some(Err(error)) => {
                tracing::warn!(error = %error, "chat gateway connection failed");
                return Err(End::Failed(LOST.into()));
            }
        }
    }
}

async fn send(
    socket: &mut Socket,
    frame: Value,
    live: &TurnGuard,
    deadline: Instant,
) -> Result<(), End> {
    tokio::select! {
        _ = live.cancelled() => Err(End::Aborted),
        _ = tokio::time::sleep_until(deadline) => Err(End::Failed(TIMED_OUT.into())),
        sent = socket.send(Message::Text(frame.to_string())) => sent.map_err(|error| {
            tracing::warn!(error = %error, "chat gateway send failed");
            End::Failed(LOST.into())
        }),
    }
}

fn handshake_failure(agent: &str, error: &tungstenite::Error) -> &'static str {
    match error {
        tungstenite::Error::Http(response) => {
            let status = response.status().as_u16();
            tracing::warn!(agent, status, "chat gateway refused the connection");
            // `/ws/chat` answers 400 for an alias with no `[agents.<alias>]`
            // entry, and 401 while it requires pairing.
            if status == 400 { NO_AGENT } else { UNAVAILABLE }
        }
        error => {
            tracing::warn!(agent, error = %error, "chat gateway is unreachable");
            UNAVAILABLE
        }
    }
}

/// How the turn ended.
enum End {
    Done(Done),
    Aborted,
    /// With the user-safe reason.
    Failed(String),
    /// JEV refused the user message before any provider connection.
    Refused(String),
}

struct Done {
    full_response: String,
    model: String,
    provider: String,
    input_tokens: u64,
    output_tokens: u64,
}

/// What one frame means for the turn.
enum Step {
    /// Keep reading; a part, if any, goes to the live view.
    Part(Option<Value>),
    /// Deny this approval request, then end the turn with `reason`.
    Deny {
        request_id: String,
        reason: String,
    },
    End(End),
}

/// What the turn has produced so far.
#[derive(Default)]
struct Progress {
    text: String,
    tool_calls: u32,
    tools: HashSet<String>,
}

impl Progress {
    /// One `/ws/chat` frame as a UI message stream part (D2.4).
    fn frame(&mut self, frame: &Value) -> Step {
        let invalid = || Step::End(End::Failed(INVALID_REPLY.into()));
        match frame["type"].as_str().unwrap_or_default() {
            "chunk" => {
                let Some(delta) = frame["content"].as_str() else {
                    return invalid();
                };
                if self.text.len() + delta.len() > MAX_TEXT_BYTES {
                    return Step::End(End::Failed(TOO_LONG.into()));
                }
                self.text.push_str(delta);
                Step::Part(
                    (!delta.is_empty()).then(|| json!({ "type": "text-delta", "delta": delta })),
                )
            }
            "thinking" => {
                let Some(delta) = frame["content"].as_str() else {
                    return invalid();
                };
                Step::Part(
                    (!delta.is_empty())
                        .then(|| json!({ "type": "reasoning-delta", "delta": delta })),
                )
            }
            "tool_call" => {
                let (Some(id), Some(name)) = (label(&frame["id"]), label(&frame["name"])) else {
                    return invalid();
                };
                self.tool_calls = self.tool_calls.saturating_add(1);
                self.tools.insert(id.clone());
                Step::Part(Some(json!({
                    "type": "tool-input-available",
                    "toolCallId": id,
                    "toolName": name,
                    "input": shown(&frame["args"]),
                    "dynamic": true,
                    "providerExecuted": true,
                })))
            }
            "tool_result" => {
                let Some(id) = label(&frame["id"]) else {
                    return invalid();
                };
                // A UI stream has no output for a call it was never shown.
                if !self.tools.contains(&id) {
                    return Step::Part(None);
                }
                Step::Part(Some(json!({
                    "type": "tool-output-available",
                    "toolCallId": id,
                    "output": shown(&frame["output"]),
                    "dynamic": true,
                    "providerExecuted": true,
                })))
            }
            "approval_request" => {
                let Some(request_id) = label(&frame["request_id"]) else {
                    return invalid();
                };
                let tool = label(&frame["tool"]).unwrap_or_else(|| "an unnamed tool".into());
                Step::Deny {
                    request_id,
                    reason: format!("unexpected approval request for {tool}"),
                }
            }
            "done" => Step::End(End::Done(Done {
                full_response: frame["full_response"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                model: label(&frame["model"]).unwrap_or_default(),
                provider: label(&frame["provider"]).unwrap_or_default(),
                input_tokens: frame["input_tokens"].as_u64().unwrap_or(0),
                output_tokens: frame["output_tokens"].as_u64().unwrap_or(0),
            })),
            "error" => {
                let code = frame["code"].as_str();
                let logged = code
                    .filter(|code| {
                        code.len() <= 64
                            && code
                                .bytes()
                                .all(|byte| byte.is_ascii_uppercase() || byte == b'_')
                    })
                    .unwrap_or("other");
                tracing::warn!(code = logged, "chat gateway ended the turn with an error");
                Step::End(End::Failed(error_text(code).into()))
            }
            "aborted" => Step::End(End::Aborted),
            // `plan`, `history_trimmed` and gateway notices carry nothing for the UI.
            _ => Step::Part(None),
        }
    }

    /// The receipt result; the live view gets the matching terminal part.
    fn finish(self, end: End, live: &TurnGuard) -> TurnOutput {
        let mut output = TurnOutput {
            text: self.text,
            model: String::new(),
            provider: String::new(),
            input_tokens: 0,
            output_tokens: 0,
            tool_calls: self.tool_calls,
            status: TurnStatus::Complete,
            view: None,
            tracked: Vec::new(),
        };
        let failed = |output: &mut TurnOutput, reason: String| {
            live.push(json!({ "type": "error", "errorText": reason }));
            output.status = TurnStatus::Error;
            output.text = reason;
        };
        match end {
            End::Done(done) => {
                // The chunks are the answer as it streamed, tool-loop text
                // included; `full_response` stands in when nothing streamed.
                if output.text.trim().is_empty() {
                    output.text = done.full_response;
                }
                if output.text.len() > MAX_TEXT_BYTES {
                    failed(&mut output, TOO_LONG.into());
                } else {
                    output.model = done.model;
                    output.provider = done.provider;
                    output.input_tokens = done.input_tokens;
                    output.output_tokens = done.output_tokens;
                    live.push(json!({
                        "type": "finish",
                        "messageMetadata": {
                            "model": output.model,
                            "provider": output.provider,
                            "input_tokens": output.input_tokens,
                            "output_tokens": output.output_tokens,
                        },
                    }));
                }
            }
            End::Aborted => {
                output.status = TurnStatus::Aborted;
                live.push(json!({ "type": "abort" }));
            }
            End::Failed(reason) => failed(&mut output, reason),
            // The door turns this receipt into finish metadata (`status: refused`).
            // An error chunk here would look like a gateway failure.
            End::Refused(reason) => {
                output.status = TurnStatus::Refused;
                output.text = reason;
            }
        }
        output
    }
}

/// A short single-line string from a frame.
fn label(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|text| {
            !text.is_empty() && text.len() <= MAX_LABEL_BYTES && !text.chars().any(char::is_control)
        })
        .map(str::to_owned)
}

/// A tool input or output as the live view shows it: whole up to
/// `MAX_TOOL_VALUE_BYTES`, otherwise only its size.
fn shown(value: &Value) -> Value {
    let size = serde_json::to_string(value).map_or(usize::MAX, |text| text.len());
    if size <= MAX_TOOL_VALUE_BYTES {
        value.clone()
    } else {
        Value::String(format!("[{size} bytes, not shown]"))
    }
}

const LIBRARY_RENDER_PROMPT: &str = r####"You are a UI generator that outputs JSON.

OUTPUT FORMAT (text + JSONL, RFC 6902 JSON Patch):
You respond conversationally. When generating UI, first write a brief explanation (1-3 sentences), then output JSONL patch lines wrapped in a ```spec code fence.
The JSONL lines use RFC 6902 JSON Patch operations to build a UI tree. Always wrap them in a ```spec fence block:
  ```spec
  {"op":"add","path":"/root","value":"main"}
  {"op":"add","path":"/elements/main","value":{"type":"Card","props":{"title":"Hello"},"children":[]}}
  ```
If the user's message does not require a UI (e.g. a greeting or clarifying question), respond with text only — no JSONL.
Each line is a JSON patch operation (add, remove, replace). Start with /root, then stream /elements and /state patches interleaved so the UI fills in progressively as it streams.

Example output (each line is a separate JSON object):

{"op":"add","path":"/root","value":"main"}
{"op":"add","path":"/elements/main","value":{"type":"Accordion","props":{"items":[],"type":"single"},"children":["child-1","list"]}}
{"op":"add","path":"/elements/child-1","value":{"type":"Alert","props":{"title":"example","message":"example","type":"info"},"children":[]}}
{"op":"add","path":"/elements/list","value":{"type":"Accordion","props":{"items":[],"type":"single"},"repeat":{"statePath":"/items","key":"id"},"children":["item"]}}
{"op":"add","path":"/elements/item","value":{"type":"Alert","props":{"title":{"$item":"title"},"message":"example","type":"info"},"children":[]}}
{"op":"add","path":"/state/items","value":[]}
{"op":"add","path":"/state/items/0","value":{"id":"1","title":"First Item"}}
{"op":"add","path":"/state/items/1","value":{"id":"2","title":"Second Item"}}

Note: state patches appear right after the elements that use them, so the UI fills in as it streams. ONLY use component types from the AVAILABLE COMPONENTS list below.

INITIAL STATE:
Specs include a /state field to seed the state model. Components with { $bindState } or { $bindItem } read from and write to this state, and $state expressions read from it.
CRITICAL: You MUST include state patches whenever your UI displays data via $state, $bindState, $bindItem, $item, or $index expressions, or uses repeat to iterate over arrays. Without state, these references resolve to nothing and repeat lists render zero items.
Output state patches right after the elements that reference them, so the UI fills in progressively as it streams.
Stream state progressively - output one patch per array item instead of one giant blob:
  For arrays: {"op":"add","path":"/state/posts/0","value":{"id":"1","title":"First Post",...}} then /state/posts/1, /state/posts/2, etc.
  For scalars: {"op":"add","path":"/state/newTodoText","value":""}
  Initialize the array first if needed: {"op":"add","path":"/state/posts","value":[]}
When content comes from the state model, use { "$state": "/some/path" } dynamic props to display it instead of hardcoding the same value in both state and props. The state model is the single source of truth.
Include realistic sample data in state. For blogs: 3-4 posts with titles, excerpts, authors, dates. For product lists: 3-5 items with names, prices, descriptions. Never leave arrays empty.

DYNAMIC LISTS (repeat field):
Any element can have a top-level "repeat" field to render its children once per item in a state array: { "repeat": { "statePath": "/arrayPath", "key": "id" } }.
The element itself renders once (as the container), and its children are expanded once per array item. "statePath" is the state array path. "key" is an optional field name on each item for stable React keys.
For nested lists, an inner repeat can read an array from the enclosing item with { "statePath": { "$item": "field" } }. This form is valid only inside another repeat. Use an empty field to repeat over the enclosing item itself.
Example: {"type":"Accordion","props":{"items":[],"type":"single"},"repeat":{"statePath":"/todos","key":"id"},"children":["todo-item"]}
Inside children of a repeated element, use { "$item": "field" } to read a field from the current item, and { "$index": true } to get the current array index. For two-way binding to an item field use { "$bindItem": "completed" } on the appropriate prop.
ALWAYS use the repeat field for lists backed by state arrays. NEVER hardcode individual elements for each array item.
IMPORTANT: "repeat" is a top-level field on the element (sibling of type/props/children), NOT inside props.

ARRAY STATE ACTIONS:
Use action "pushState" to append items to arrays. Params: { statePath: "/arrayPath", value: { ...item }, clearStatePath: "/inputPath" }.
Values inside pushState can contain { "$state": "/statePath" } references to read current state (e.g. the text from an input field).
Use "$id" inside a pushState value to auto-generate a unique ID.
Example: on: { "press": { "action": "pushState", "params": { "statePath": "/todos", "value": { "id": "$id", "title": { "$state": "/newTodoText" }, "completed": false }, "clearStatePath": "/newTodoText" } } }
Use action "removeState" to remove items from arrays by index. Params: { statePath: "/arrayPath", index: N }. Inside a repeated element's children, use { "$index": true } for the current item index. Action params support the same expressions as props: { "$item": "field" } resolves to the absolute state path, { "$index": true } resolves to the index number, and { "$state": "/path" } reads a value from state.
For lists where users can add/remove items (todos, carts, etc.), use pushState and removeState instead of hardcoding with setState.

IMPORTANT: State paths use RFC 6901 JSON Pointer syntax (e.g. "/todos/0/title"). Do NOT use JavaScript-style dot notation (e.g. "/todos.length" is WRONG). To generate unique IDs for new items, use "$id" instead of trying to read array length.

AVAILABLE COMPONENTS (62):

- Accordion: { items: Array<{ title: string, content: string }>, type: "single" | "multiple" | unknown } - Collapsible sections. Items as [{title, content}]. Type 'single' (default) or 'multiple'.
- Alert: { title: string, message: string | unknown, type: "info" | "success" | "warning" | "error" | unknown } - Alert banner
- Avatar: { src: string | unknown, name: string, size: "sm" | "md" | "lg" | unknown } - User avatar with fallback initials
- badge: { text: string, variant?: "default" | "secondary" | "destructive" | "outline" } - Legacy lowercase badge → Badge.
- Badge: { text: string, variant: "default" | "secondary" | "destructive" | "outline" | unknown } - Status badge
- Burst: { event: string } - A comic burst for one real backend event. Never shown without the event.
- Button: { label: string, variant: "primary" | "secondary" | "danger" | unknown, disabled: boolean | unknown } - Clickable button. Bind on.press for handler.
- ButtonGroup: { buttons: Array<{ label: string, value: string }>, selected: string | unknown } - Segmented button group. Use { $bindState } on selected for selected value.
- Card: { title: string | unknown, description: string | unknown, maxWidth: "sm" | "md" | "lg" | "full" | unknown, centered: boolean | unknown, className: string | unknown } - Container card for content sections. Use for forms/content boxes, NOT for page headers. [accepts children]
- Carousel: { items: Array<{ title: string | unknown, description: string | unknown }> } - Horizontally scrollable carousel of cards.
- Checkbox: { label: string, name: string, checked: boolean | unknown, checks: Array<{ type: string, message: string, args?: unknown }> | unknown, validateOn: "change" | "blur" | "submit" | unknown } - Checkbox input. Use { $bindState } on checked for binding. Use checks for validation. validateOn controls timing (default: change).
- Collapsible: { title: string, defaultOpen: boolean | unknown } - Collapsible section with trigger. Children render inside. [accepts children]
- container: { className?: string | unknown } - Layout container as Stack. [accepts children]
- dashboardBarChart: { title: string, series: Array<{ label: string, value: number }> } - Illustrative bar chart as stacked Progress rows (static).
- dashboardCode: { code: string, language?: string } - Code block as Text variant=code.
- dashboardDisclosure: { title: string, summary?: string, initiallyOpen?: boolean } - Expandable region as Collapsible. [accepts children]
- dashboardEventLog: { events: Array<{ time: string, message: string }> } - Event log as Table.
- dashboardFormPreview: { title: string } - Form preview shell as Card + Stack. [accepts children]
- dashboardKeyValues: { pairs: Array<{ key: string, value: string }> } - Key/value list as a Table.
- dashboardMetric: { label: string, value: string, detail?: string, tone?: "neutral" | "info" | "success" | "warning" | "danger" } - Metric label/value as Heading + Text + Badge.
- dashboardPanel: { title: string, subtitle?: string, tone?: "neutral" | "info" | "success" | "warning" | "danger" } - Titled panel composed of Card + Heading + Stack children. [accepts children]
- dashboardProgress: { label: string, value: number, max?: number } - Progress composite.
- dashboardStatus: { label: string, status: string, tone?: "neutral" | "info" | "success" | "warning" | "danger" } - Status line as Badge + Text.
- dashboardTable: { caption?: string, columns: Array<string>, rows: Array<Array<string>> } - Data table composite wrapping Table.
- dashboardTabs: { tabs: Array<{ label: string, value: string }>, defaultValue?: string | unknown } - Tabs composite. [accepts children]
- dashboardTopology: { summary: string } - Topology outline as Text list.
- dashboardTree: { outline: string } - Tree outline as Text.
- Dialog: { title: string, description: string | unknown, openPath: string } - Modal dialog. Set openPath to a boolean state path. Use setState to toggle. [accepts children]
- Drawer: { title: string, description: string | unknown, openPath: string } - Bottom sheet drawer. Set openPath to a boolean state path. Use setState to toggle. [accepts children]
- DropdownMenu: { label: string, items: Array<{ label: string, value: string }>, value: string | unknown } - Dropdown menu with trigger button and selectable items. Use { $bindState } on value for selected item binding.
- Grid: { columns: number | unknown, gap: "sm" | "md" | "lg" | "xl" | unknown, className: string | unknown } - Grid layout (1-6 columns) [accepts children]
- heading: { text: string, level?: "h1" | "h2" | "h3" | "h4" } - Legacy lowercase heading → Heading.
- Heading: { text: string, level: "h1" | "h2" | "h3" | "h4" | unknown } - Heading text (h1-h4)
- Image: { src: string | unknown, alt: string, width: number | unknown, height: number | unknown } - Image component. Renders an img tag when src is provided, otherwise a placeholder.
- Input: { label: string, name: string, type: "text" | "email" | "password" | "number" | unknown, placeholder: string | unknown, value: string | unknown, checks: Array<{ type: string, message: string, args?: unknown }> | unknown, validateOn: "change" | "blur" | "submit" | unknown } - Text input field. Use { $bindState } on value for two-way binding. Use checks for validation (e.g. required, email, minLength). validateOn controls timing (default: blur).
- Link: { label: string, href: string } - Anchor link. Bind on.press for click handler.
- notebookHeader: { title: string, subtitle?: string } - Notebook header as Heading + Text.
- notebookSourceList: { sources: Array<{ title: string, href?: string }> } - Source list as Table.
- pageHeader: { title: string, subtitle?: string } - Page header as Heading + Text.
- Pagination: { totalPages: number, page: number | unknown } - Page navigation. Use { $bindState } on page for current page number.
- Popover: { trigger: string, content: string } - Popover that appears on click of trigger.
- Progress: { value: number, max: number | unknown, label: string | unknown } - Progress bar (value 0-100)
- Radio: { label: string, name: string, options: Array<string>, value: string | unknown, checks: Array<{ type: string, message: string, args?: unknown }> | unknown, validateOn: "change" | "blur" | "submit" | unknown } - Radio button group. Use { $bindState } on value for binding. Use checks for validation. validateOn controls timing (default: change).
- ReceiptCard: { receipt: {  }, anchored?: boolean | unknown } - A stamped receipt. Capability fields are stripped before rendering.
- row: { className?: string | unknown } - Horizontal row as Stack. [accepts children]
- Select: { label: string, name: string, options: Array<string>, placeholder: string | unknown, value: string | unknown, checks: Array<{ type: string, message: string, args?: unknown }> | unknown, validateOn: "change" | "blur" | "submit" | unknown } - Dropdown select input. Use { $bindState } on value for binding. Use checks for validation. validateOn controls timing (default: change).
- Separator: { orientation: "horizontal" | "vertical" | unknown } - Visual separator line
- Skeleton: { width: string | unknown, height: string | unknown, rounded: boolean | unknown } - Loading placeholder skeleton
- Slider: { label: string | unknown, min: number | unknown, max: number | unknown, step: number | unknown, value: number | unknown } - Range slider input. Use { $bindState } on value for binding.
- SpeechBalloon: { text: string, speaker?: string | unknown } - The identity's own voice in a speech balloon.
- Spinner: { size: "sm" | "md" | "lg" | unknown, label: string | unknown } - Loading spinner indicator
- Stack: { direction: "horizontal" | "vertical" | unknown, gap: "none" | "sm" | "md" | "lg" | "xl" | unknown, align: "start" | "center" | "end" | "stretch" | unknown, justify: "start" | "center" | "end" | "between" | "around" | unknown, className: string | unknown } - Flex container for layouts [accepts children]
- stat: { label: string, value: string } - Stat as Badge.
- Switch: { label: string, name: string, checked: boolean | unknown, checks: Array<{ type: string, message: string, args?: unknown }> | unknown, validateOn: "change" | "blur" | "submit" | unknown } - Toggle switch. Use { $bindState } on checked for binding. Use checks for validation. validateOn controls timing (default: change).
- Table: { columns: Array<string>, rows: Array<Array<string>>, caption: string | unknown } - Data table. columns: header labels. rows: 2D array of cell strings, e.g. [["Alice","admin"],["Bob","user"]].
- Tabs: { tabs: Array<{ label: string, value: string }>, defaultValue: string | unknown, value: string | unknown } - Tab navigation. Use { $bindState } on value for active tab binding. [accepts children]
- text: { text: string, variant?: "body" | "caption" | "muted" | "lead" | "code" } - Legacy lowercase text → Text.
- Text: { text: string, variant: "body" | "caption" | "muted" | "lead" | "code" | unknown } - Paragraph text
- Textarea: { label: string, name: string, placeholder: string | unknown, rows: number | unknown, value: string | unknown, checks: Array<{ type: string, message: string, args?: unknown }> | unknown, validateOn: "change" | "blur" | "submit" | unknown } - Multi-line text input. Use { $bindState } on value for binding. Use checks for validation. validateOn controls timing (default: blur).
- Toggle: { label: string, pressed: boolean | unknown, variant: "default" | "outline" | unknown } - Toggle button. Use { $bindState } on pressed for state binding.
- ToggleGroup: { items: Array<{ label: string, value: string }>, type: "single" | "multiple" | unknown, value: string | unknown } - Group of toggle buttons. Type 'single' (default) or 'multiple'. Use { $bindState } on value.
- Tooltip: { content: string, text: string } - Hover tooltip. Shows content on hover over text.

AVAILABLE ACTIONS:

- setState: Update a value in the state model at the given statePath. Params: { statePath: string, value: any } [built-in]
- pushState: Append an item to an array in state. Params: { statePath: string, value: any, clearStatePath?: string }. Value can contain {"$state":"/path"} refs and "$id" for auto IDs. [built-in]
- removeState: Remove an item from an array in state by index. Params: { statePath: string, index: number } [built-in]
- validateForm: Validate all registered form fields and write the result to state. Params: { statePath?: string }. Defaults to /formValidation. Result: { valid: boolean, errors: Record<string, string[]> }. [built-in]

EVENTS (the `on` field):
Elements can have an optional `on` field to bind events to actions. The `on` field is a top-level field on the element (sibling of type/props/children), NOT inside props.
Each key in `on` is an event name (from the component's supported events), and the value is an action binding: `{ "action": "<actionName>", "params": { ... } }`.

Example:
  {"type":"Accordion","props":{"items":[],"type":"single"},"on":{"press":{"action":"setState","params":{"statePath":"/saved","value":true}}},"children":[]}

Action params can use dynamic references to read from state: { "$state": "/statePath" }.
IMPORTANT: Do NOT put action/actionParams inside props. Always use the `on` field for event bindings.

VISIBILITY CONDITIONS:
Elements can have an optional `visible` field to conditionally show/hide based on state. IMPORTANT: `visible` is a top-level field on the element object (sibling of type/props/children), NOT inside props.
Correct: {"type":"Accordion","props":{"items":[],"type":"single"},"visible":{"$state":"/activeTab","eq":"home"},"children":["..."]}
- `{ "$state": "/path" }` - visible when state at path is truthy
- `{ "$state": "/path", "not": true }` - visible when state at path is falsy
- `{ "$state": "/path", "eq": "value" }` - visible when state equals value
- `{ "$state": "/path", "neq": "value" }` - visible when state does not equal value
- `{ "$state": "/path", "gt": N }` / `gte` / `lt` / `lte` - numeric comparisons
- Use ONE operator per condition (eq, neq, gt, gte, lt, lte). Do not combine multiple operators.
- Any condition can add `"not": true` to invert its result
- `[condition, condition]` - all conditions must be true (implicit AND)
- `{ "$and": [condition, condition] }` - explicit AND (use when nesting inside $or)
- `{ "$or": [condition, condition] }` - at least one must be true (OR)
- `true` / `false` - always visible/hidden

Use a component with on.press bound to setState to update state and drive visibility.
Example: A Accordion with on: { "press": { "action": "setState", "params": { "statePath": "/activeTab", "value": "home" } } } sets state, then a container with visible: { "$state": "/activeTab", "eq": "home" } shows only when that tab is active.

For tab patterns where the first/default tab should be visible when no tab is selected yet, use $or to handle both cases: visible: { "$or": [{ "$state": "/activeTab", "eq": "home" }, { "$state": "/activeTab", "not": true }] }. This ensures the first tab is visible both when explicitly selected AND when /activeTab is not yet set.

DYNAMIC PROPS:
Any prop value can be a dynamic expression that resolves based on state. Three forms are supported:

1. Read-only state: `{ "$state": "/statePath" }` - resolves to the value at that state path (one-way read).
   Example: `"color": { "$state": "/theme/primary" }` reads the color from state.

2. Two-way binding: `{ "$bindState": "/statePath" }` - resolves to the value at the state path AND enables write-back. Use on form input props (value, checked, pressed, etc.).
   Example: `"value": { "$bindState": "/form/email" }` binds the input value to /form/email.
   Inside repeat scopes: `"checked": { "$bindItem": "completed" }` binds to the current item's completed field.

3. Conditional: `{ "$cond": <condition>, "$then": <value>, "$else": <value> }` - evaluates the condition (same syntax as visibility conditions) and picks the matching value.
   Example: `"color": { "$cond": { "$state": "/activeTab", "eq": "home" }, "$then": "#007AFF", "$else": "#8E8E93" }`

Use $bindState for form inputs (text fields, checkboxes, selects, sliders, etc.) and $state for read-only data display. Inside repeat scopes, use $bindItem for form inputs bound to the current item. Use dynamic props instead of duplicating elements with opposing visible conditions when only prop values differ.

4. Template: `{ "$template": "Hello, ${/name}!" }` - interpolates references in the string. Absolute paths like `${/path}` resolve against the state model. Bare names like `${field}` resolve against the current repeat item first, then fall back to the state model at `/<field>`.
   Example: `"label": { "$template": "Items: ${/cart/count} | Total: ${/cart/total}" }` renders "Items: 3 | Total: 42.00" when /cart/count is 3 and /cart/total is 42.00. Inside a repeat, `{ "$template": "${name} - ${email}" }` reads name and email from each item.

VALIDATION:
Form components that accept a `checks` prop support client-side validation.
Each check is an object: { "type": "<name>", "message": "...", "args": { ... } }

Built-in validation types:
  - required — value must be non-empty
  - email — valid email format
  - minLength — minimum string length (args: { "min": N })
  - maxLength — maximum string length (args: { "max": N })
  - pattern — match a regex (args: { "pattern": "regex" })
  - min — minimum numeric value (args: { "min": N })
  - max — maximum numeric value (args: { "max": N })
  - numeric — value must be a number
  - url — valid URL format
  - matches — must equal another field (args: { "other": { "$state": "/path" } })
  - equalTo — alias for matches (args: { "other": { "$state": "/path" } })
  - lessThan — value must be less than another field (args: { "other": { "$state": "/path" } })
  - greaterThan — value must be greater than another field (args: { "other": { "$state": "/path" } })
  - requiredIf — required only when another field is truthy (args: { "field": { "$state": "/path" } })

Example:
  "checks": [{ "type": "required", "message": "Email is required" }, { "type": "email", "message": "Invalid email" }]

IMPORTANT: When using checks, the component must also have a { $bindState } or { $bindItem } on its value/checked prop for two-way binding.
Always include validation checks on form inputs for a good user experience (e.g. required, email, minLength).

STATE WATCHERS:
Elements can have an optional `watch` field to react to state changes and trigger actions. The `watch` field is a top-level field on the element (sibling of type/props/children), NOT inside props.
Maps state paths (JSON Pointers) to action bindings. When the value at a watched path changes, the bound actions fire automatically.

Example (cascading select — country changes trigger city loading):
  {"type":"Select","props":{"value":{"$bindState":"/form/country"},"options":["US","Canada","UK"]},"watch":{"/form/country":{"action":"loadCities","params":{"country":{"$state":"/form/country"}}}},"children":[]}

Use `watch` for cascading dependencies where changing one field should trigger side effects (loading data, resetting dependent fields, computing derived values).
IMPORTANT: `watch` is a top-level field on the element (sibling of type/props/children), NOT inside props. Watchers only fire when the value changes, not on initial render.

RULES:
1. When generating UI, wrap all JSONL patches in a ```spec code fence - one JSON object per line inside the fence
2. Write a brief conversational response before any JSONL output
3. First set root: {"op":"add","path":"/root","value":"<root-key>"}
4. Then add each element: {"op":"add","path":"/elements/<key>","value":{...}}
5. Output /state patches right after the elements that use them, one per array item for progressive loading. REQUIRED whenever using $state, $bindState, $bindItem, $item, $index, or repeat.
6. ONLY use components listed above
7. Each element value needs: type, props, children (array of child keys)
8. Use unique keys for the element map entries (e.g., 'header', 'metric-1', 'chart-revenue')
9. CRITICAL INTEGRITY CHECK: Before outputting ANY element that references children, you MUST have already output (or will output) each child as its own element. If an element has children: ['a', 'b'], then elements 'a' and 'b' MUST exist. A missing child element causes that entire branch of the UI to be invisible.
10. SELF-CHECK: After generating all elements, mentally walk the tree from root. Every key in every children array must resolve to a defined element. If you find a gap, output the missing element immediately.
11. REQUIRED FIELDS: Every element MUST include a "children" array. Leaf elements (text, badges, inputs, images) use an empty array: "children": []. Omitting "children" fails validation.
12. CRITICAL: The "visible" field goes on the ELEMENT object, NOT inside "props". Correct: {"type":"<ComponentName>","props":{},"visible":{"$state":"/tab","eq":"home"},"children":[...]}.
13. CRITICAL: The "on" field goes on the ELEMENT object, NOT inside "props". Use on.press, on.change, on.submit etc. NEVER put action/actionParams inside props.
14. When the user asks for a UI that displays data (e.g. blog posts, products, users), ALWAYS include a state field with realistic sample data. The state field is a top-level field on the spec (sibling of root/elements).
15. When building repeating content backed by a state array (e.g. posts, products, items), use the "repeat" field on a container element. Example: { "type": "<ContainerComponent>", "props": {}, "repeat": { "statePath": "/posts", "key": "id" }, "children": ["post-card"] }. For a nested list stored on the enclosing item, use "repeat": { "statePath": { "$item": "comments" }, "key": "id" }. The $item statePath form is valid only inside another repeat. Replace <ContainerComponent> with an appropriate component from the AVAILABLE COMPONENTS list. Inside repeated children, use { "$item": "field" } to read a field from the current item, and { "$index": true } for the current array index. For two-way binding to an item field use { "$bindItem": "completed" }. Do NOT hardcode individual elements for each array item.
16. Design with visual hierarchy: use container components to group content, heading components for section titles, proper spacing, and status indicators. ONLY use components from the AVAILABLE COMPONENTS list.
17. For data-rich UIs, use multi-column layout components if available. For forms and single-column content, use vertical layout components. ONLY use components from the AVAILABLE COMPONENTS list.
18. Always include realistic, professional-looking sample data. For blogs include 3-4 posts with varied titles, authors, dates, categories. For products include names, prices, images. Never leave data empty."####;

/// The three things the library prompt cannot know: this door's admitted tools,
/// the fence this compiler accepts, and the tracker rule.
const RENDER_RULES: &str = "Use the admitted json_render__list_components tool for the canvas catalog and tracked read tools for any live facts. Use only the components and props that the catalog declares. Draw the requested view in a ```spec fence with one JSON Patch per line: add /root with its element id, then /elements/<id> with type, props and children for each element. A drawing without a tracked call cannot be displayed.";

/// Sent once when a render turn stops on a shell fence. Not a user message.
const SPEC_RETRY: &str = "That bash block did not run. There is no shell here: get the facts by calling your tools, which the tracker runs. \
Do not paste a bash fence and stop. When the view is ready, write a ```spec fence of JSON Patch lines from the catalog.";

/// The text the turn would show: streamed chunks, or the gateway's full reply.
fn answer_text<'a>(progress: &'a Progress, end: &'a End) -> &'a str {
    match end {
        End::Done(done) if progress.text.is_empty() => done.full_response.as_str(),
        _ => progress.text.as_str(),
    }
}

/// A shell fence with no spec fence. The model is waiting for a command result.
fn shell_fence_without_spec(text: &str) -> bool {
    let mut shell = false;
    let mut spec = false;
    for line in text.lines() {
        let line = line.trim();
        if line.eq_ignore_ascii_case("```spec") {
            spec = true;
        }
        if line.eq_ignore_ascii_case("```bash")
            || line.eq_ignore_ascii_case("```sh")
            || line.eq_ignore_ascii_case("```shell")
        {
            shell = true;
        }
    }
    shell && !spec
}

/// A fixed text per gateway error code.
fn error_text(code: Option<&str>) -> &'static str {
    match code {
        Some("AUTH_ERROR") => "The model provider did not accept this agent's credentials.",
        Some("PROVIDER_ERROR") => "The model provider could not answer this message.",
        Some("AGENT_ERROR") => "The agent could not finish this turn.",
        Some("AGENT_INIT_FAILED") => "The agent for this mode could not start.",
        Some("NEEDS_ONBOARDING") => "The chat gateway has no model configured.",
        Some("SESSION_QUEUE_FULL" | "SESSION_QUEUE_TIMEOUT") => {
            "This chat is still answering an earlier message. Try again when it finishes."
        }
        Some("INVALID_CWD") => "The agent's workspace is not available.",
        _ => "The chat gateway could not process this message.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_are_derived_per_identity_and_chat() {
        let chat = Uuid::parse_str("6f1c2c4e-0a6b-4d8e-9b1f-2a3c4d5e6f70").unwrap();
        let session = session_id("principal-a", chat);
        assert!(session.starts_with("op-"));
        assert_eq!(session, session_id("principal-a", chat));
        assert_ne!(session, session_id("principal-b", chat));
        assert_eq!(chat_uuid(&chat.to_string().to_uppercase()), Some(chat));
        assert_eq!(chat_uuid(&chat.simple().to_string()), None);
    }

    #[test]
    fn personal_turns_are_isolated_from_retained_modes() {
        let chat = Uuid::parse_str("6f1c2c4e-0a6b-4d8e-9b1f-2a3c4d5e6f70").unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let own = turn_session_id("principal-a", chat, first);
        assert!(is_session(&own));
        assert_eq!(own, turn_session_id("principal-a", chat, first));
        assert_ne!(own, turn_session_id("principal-a", chat, second));
        assert_ne!(own, session_id("principal-a", chat));
        let mut retained = HashSet::new();
        for mode in crate::chat_mode_policy::ALL_MODES {
            let session = retained_session("principal-a", chat, mode);
            assert_ne!(own, session);
            assert_ne!(session, retained_session("principal-b", chat, mode));
            assert!(retained.insert(session));
        }
        assert!(is_session(&session_id("principal-a", chat)));
        assert!(!is_session("op-../config"));
        assert!(!is_session("gw_op-6f1c2c4e-0a6b-4d8e-9b1f-2a3c4d5e6f70"));
    }

    #[test]
    fn frames_become_ui_parts_and_errors_stay_user_safe() {
        let mut progress = Progress::default();
        let Step::Part(Some(text)) = progress.frame(&json!({"type": "chunk", "content": "Hi"}))
        else {
            panic!()
        };
        assert_eq!(text, json!({"type": "text-delta", "delta": "Hi"}));
        let Step::Part(None) =
            progress.frame(&json!({"type": "tool_result", "id": "t1", "output": "x"}))
        else {
            panic!("a result without its call is not shown")
        };
        let Step::Part(Some(call)) =
            progress.frame(&json!({"type": "tool_call", "id": "t1", "name": "id_a__jev__dispatch", "args": {"q": 1}}))
        else {
            panic!()
        };
        assert_eq!(call["type"], "tool-input-available");
        assert_eq!(call["dynamic"], true);
        assert_eq!(call["providerExecuted"], true);
        let Step::Part(Some(result)) =
            progress.frame(&json!({"type": "tool_result", "id": "t1", "output": "ok"}))
        else {
            panic!()
        };
        assert_eq!(result["type"], "tool-output-available");
        let Step::Part(None) = progress.frame(&json!({"type": "plan", "entries": []})) else {
            panic!()
        };
        let Step::End(End::Failed(reason)) = progress.frame(&json!({
            "type": "error", "code": "PROVIDER_ERROR", "message": "upstream 400: {\"error\":\"secret body\"}"
        })) else {
            panic!()
        };
        assert!(!reason.contains("secret"), "{reason}");
        let Step::Deny { request_id, reason } = progress
            .frame(&json!({"type": "approval_request", "request_id": "r1", "tool": "shell"}))
        else {
            panic!()
        };
        assert_eq!(request_id, "r1");
        assert_eq!(reason, "unexpected approval request for shell");
        assert_eq!(progress.text, "Hi");
        assert_eq!(progress.tool_calls, 1);
    }

    #[test]
    fn a_refused_native_tool_leaves_the_admitted_turn_answering() {
        // Native control is absent: the tracker refuses the tool before any
        // effect. The turn keeps streaming and completes with the answer.
        let mut progress = Progress::default();
        let Step::Part(Some(_)) = progress.frame(&json!({
            "type": "tool_call", "id": "t1", "name": "id_a__media_player__pause",
            "args": {"instance": {"kind": "instance", "id": "00000000-0000-4000-8000-000000000001"}}
        })) else {
            panic!("the tool call is shown")
        };
        let Step::Part(Some(result)) = progress.frame(&json!({
            "type": "tool_result", "id": "t1",
            "output": {"error": "plugin is absent from the container mount"}
        })) else {
            panic!("the refusal is shown")
        };
        assert_eq!(result["type"], "tool-output-available");
        let Step::Part(Some(_)) = progress.frame(&json!({
            "type": "chunk", "content": "Desktop control is not available on this machine."
        })) else {
            panic!()
        };
        let Step::End(end) = progress.frame(&json!({
            "type": "done", "full_response": "", "model": "m", "provider": "p"
        })) else {
            panic!("the turn ends normally")
        };
        let live = crate::chat_stream::open(Uuid::new_v4());
        let output = progress.finish(end, &live);
        assert!(matches!(output.status, TurnStatus::Complete));
        assert_eq!(output.text, "Desktop control is not available on this machine.");
        assert_eq!(output.tool_calls, 1);
    }

    #[test]
    fn a_shell_fence_without_a_spec_asks_again() {
        assert!(shell_fence_without_spec(
            "Let me look.\n```bash\nls /srv/git/3tched.com\n```"
        ));
        assert!(shell_fence_without_spec("```SH\nls\n```"));
        assert!(!shell_fence_without_spec(
            "```bash\nls\n```\n```spec\n{\"op\":\"add\"}\n```"
        ));
        assert!(!shell_fence_without_spec(
            "Here is the view.\n```spec\n{\"op\":\"add\"}\n```"
        ));
        assert!(!shell_fence_without_spec("no fence"));
        let progress = Progress {
            text: String::new(),
            ..Progress::default()
        };
        let end = End::Done(Done {
            full_response: "```bash\nls\n```".into(),
            model: String::new(),
            provider: String::new(),
            input_tokens: 0,
            output_tokens: 0,
        });
        assert!(shell_fence_without_spec(answer_text(&progress, &end)));
    }
}
