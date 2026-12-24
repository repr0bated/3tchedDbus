# op-web

> Unified web server for op-dbus-v2 - consolidates all HTTP services

| | |
|---|---|
| Path | `crates/op-web` |
| Package | `op-web` |
| Workspace member | yes |
| Source lines | 13194 |
| Entry | `crates/op-web/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-web: Unified Web Server for op-dbus-v2

This crate consolidates ALL HTTP services into a single server:
- REST API for tools, agents, chat, status
- WebSocket for real-time chat
- SSE for streaming events
- Static file serving for web UI

#### Architecture

```text
┌─────────────────────────────────────────────────────────────────┐
│                      op-web Server (:8080)                       │
├─────────────────────────────────────────────────────────────────┤
│  /api/health     - Health check                                 │
│  /api/status     - System status                                │
│  /api/tools      - Tool registry                                │
│  /api/agents     - Agent management                             │
│  /api/chat       - Chat API                                     │
│  /api/events     - SSE event stream                             │
│  /ws             - WebSocket chat                               │
│  /               - Static files (WASM frontend)                 │
└─────────────────────────────────────────────────────────────────┘
```

## Binaries

- `op-web-server`

## Top-level modules (21)

`chat_store`, `door_proxy`, `email`, `groups_admin`, `handlers`, `middleware`, `orchestrator`, `privacy_container`, `privacy_network`, `privacy_openflow`, `privacy_routes`, `retention`, `routes`, `sse`, `sse_tests`, `state`, `state_manager_client`, `state_tree`, `users`, `websocket`, `wireguard`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-web/src/chat_store.rs`: JSON flat-file chat session store. Public: struct `ChatSessionStore`.
- `crates/op-web/src/door_proxy.rs`: Same-origin connector from the page to the bridge door. Public: struct `DoorProxy`, fn `door_connector`, fn `is_grpc_web`.
- `crates/op-web/src/email.rs`: Email Sending for Magic Link Authentication Public: struct `EmailConfig`, struct `EmailSender`.
- `crates/op-web/src/groups_admin.rs`: Tool Groups Admin UI Public: struct `GroupsConfig`, struct `EnabledGroups`, fn `create_groups_admin_router`.
- `crates/op-web/src/handlers/agents.rs`: Agent API handlers — sealed-door adapters (op-web agent-orchestration port). Public: fn `list_agents_handler`, fn `list_agent_types_handler`, fn `get_agent_handler`, struct `SpawnAgentRequest`, fn `spawn_agent_handler`, struct `AgentTaskRequest`, fn `agent_task_handler`, fn `kill_agent_handler`.
- `crates/op-web/src/handlers/analytics.rs`: Analytics & Accountability Handlers Public: struct `SemanticSearchParams`, struct `SemanticSearchResult`, struct `SemanticSearchResponse`, fn `semantic_search_handler`.
- `crates/op-web/src/handlers/chat.rs`: Chat API Handlers Public: struct `ChatRequest`, struct `CreateSessionRequest`, struct `ChatResponse`, fn `chat_handler`, fn `chat_stream_handler`, fn `get_history_handler`, fn `list_sessions_handler`, fn `create_session_handler`, fn `delete_session_handler`, fn `send_message_handler`, fn `get_system_prompt_handler`, fn `update_system_prompt_handler`, and 1 more.
- `crates/op-web/src/handlers/dashboard.rs`: Dashboard metrics backed only by committed, sealed SHM projections. Public: struct `DashboardMetrics`, fn `dashboard_metrics_handler`, fn `dashboard_projections_handler`.
- `crates/op-web/src/handlers/door_identity.rs`: Identity headers for ordinary HTTP doors. Not a model client.
- `crates/op-web/src/handlers/health.rs`: Health Check Handler Public: struct `HealthResponse`, fn `health_handler`.
- `crates/op-web/src/handlers/identity.rs`: Read-only access to one projected identity session. Public: struct `IdentityQuery`, fn `identity_sled_handler`.
- `crates/op-web/src/handlers/identity_self.rs`: The host cannot prove a browser's identity from its TCP source address. Public: fn `identity_self_handler`.
- `crates/op-web/src/handlers/llm.rs`: LLM API Handlers Public: struct `LlmProviderCard`, struct `LlmStatusResponse`, struct `LlmProvidersResponse`, fn `llm_status_handler`, struct `SwitchModelRequest`, fn `switch_model_handler`, fn `list_providers_handler`, fn `list_models_handler`, fn `list_models_for_provider_handler`.
- `crates/op-web/src/handlers/logs.rs`: Log handlers serve only events already published to the application bus. Public: struct `LogEntry`, fn `logs_handler`, fn `logs_stream_handler`.
- `crates/op-web/src/handlers/mail.rs`: Mail status is unavailable until the mail plugin publishes a projection. Public: struct `MailStatus`, struct `MailQueueItem`, fn `mail_status_handler`, fn `mail_queue_handler`, fn `mail_accounts_handler`.
- `crates/op-web/src/handlers/mod.rs`: HTTP Request Handlers Public: mod `agents`, mod `analytics`, mod `chat`, mod `dashboard`, mod `door_identity`, mod `health`, mod `identity`, mod `identity_self`, mod `llm`, mod `logs`, mod `mail`, mod `openclaw`, and 8 more.
- `crates/op-web/src/handlers/openclaw.rs`: OpenClaw Gateway Handlers Public: struct `OpenClawStatusResponse`, struct `OpenClawConfigResponse`, fn `openclaw_status_handler`, fn `openclaw_config_handler`, struct `OpenClawChatRequest`, fn `openclaw_chat_handler`, fn `openclaw_models_handler`.
- `crates/op-web/src/handlers/plugin_schema.rs`: Handlers to serve plugin identity from the sealed SHM blob catalog. Public: fn `plugin_list_handler`, fn `plugin_schema_handler`.
- `crates/op-web/src/handlers/privacy.rs`: Privacy Router API Handlers Public: struct `SignupRequest`, struct `SignupResponse`, struct `VerifyQuery`, struct `AccessQuery`, struct `VerifyResponse`, struct `StatusResponse`, struct `SetCredentialsRequest`, struct `SetCredentialsResponse`, struct `GoogleCallbackQuery`, fn `signup`, fn `verify`, fn `verify_redirect`, and 6 more.
- `crates/op-web/src/handlers/schema.rs`: Public: fn `schema_catalog_handler`, fn `schema_handler`.
- `crates/op-web/src/handlers/status.rs`: Status Handler - Comprehensive system status Public: struct `StatusResponse`, struct `SystemInfo`, struct `ToolsInfo`, struct `LlmInfo`, struct `AgentsInfo`, struct `ServiceStatus`, struct `NetworkInfo`, struct `InterfaceInfo`, fn `status_handler`.
- `crates/op-web/src/handlers/tools.rs`: Tool API Handlers Public: fn `list_tools_handler`, fn `get_tool_handler`, struct `DirectToolRequest`, struct `DirectToolResponse`, fn `execute_tool_handler`, fn `execute_named_tool_handler`.
- `crates/op-web/src/handlers/ui_model.rs`: Authenticated HTTP compatibility for the canonical private Gemma workspace. Public: struct `ListSpecsQuery`, struct `DeleteSpecRequest`, fn `ui_model_gallery_handler`, fn `ui_model_gallery_delete_handler`, fn `ui_model_catalog_handler`, fn `ui_model_catalog_promote_handler`, fn `ui_model_catalog_delete_handler`, fn `ui_model_plugin_schema_handler`, fn `ui_model_list_plugins_handler`.
- `crates/op-web/src/handlers/users.rs`: User Management Handlers Public: struct `UserResponse`, fn `list_users_handler`, fn `get_user_handler`.
- `crates/op-web/src/handlers/vpn.rs`: VPN information is decoy-owned. The web server has no canonical host VPN Public: struct `VpnStatus`, struct `Bandwidth`, struct `VpnConnection`, struct `VpnConfig`, fn `vpn_status_handler`, fn `vpn_connections_handler`, fn `vpn_config_handler`.
- `crates/op-web/src/lib.rs`: op-web: Unified Web Server for op-dbus-v2 Public: fn `install_tls_crypto_provider`, mod `chat_store`, mod `door_proxy`, mod `email`, mod `groups_admin`, mod `handlers`, mod `middleware`, mod `orchestrator`, mod `privacy_container`, mod `privacy_network`, mod `privacy_openflow`, mod `privacy_routes`, and 10 more.
- `crates/op-web/src/main.rs`: op-web: Main Entry Point
- `crates/op-web/src/middleware/access_log.rs`: Per-request access logging. Public: fn `access_log_middleware`.
- `crates/op-web/src/middleware/mod.rs`: Public: mod `access_log`, mod `security`, mod `spa_cache`.
- `crates/op-web/src/middleware/security.rs`: Security middleware for op-web Public: fn `extract_auth_token`, fn `require_mcp_write`, fn `require_project_admin`, fn `no_store`, fn `extract_ip`, fn `ip_security_middleware`.
- `crates/op-web/src/middleware/spa_cache.rs`: Cache headers for the single-page dashboard. Public: fn `spa_cache_middleware`.
- `crates/op-web/src/orchestrator/mod.rs`: Public: mod `types`, struct `UnifiedOrchestrator`.
- `crates/op-web/src/orchestrator/types.rs`: Public: MAX_TURNS `usize`, struct `OrchestratorConfig`, enum `OrchestratorEvent`, struct `ToolResult`, struct `OrchestratorResponse`.
- `crates/op-web/src/privacy_container.rs`: Per-user privacy container publication. Public: struct `PrivacyContainerConfig`, fn `ensure_user_container`.
- `crates/op-web/src/privacy_network.rs`: Host privacy fabric provisioning belongs to an admitted backend plugin. Public: PROVISIONING_AVAILABLE `bool`, fn `ensure_host_privacy_network`.
- `crates/op-web/src/privacy_openflow.rs`: Public: struct `OpenFlowConfig`, struct `BridgeFlowConfig`, struct `FlowEntry`, enum `FlowAction`, struct `SocketPort`, enum `SocketPortType`, fn `publish_openflow_for_privacy_routes`.
- `crates/op-web/src/privacy_routes.rs`: Public: struct `PrivacyRoutesState`, struct `PrivacyRoute`, fn `publish_user_privacy_route`, fn `derive_route_id`.
- `crates/op-web/src/retention.rs`: Email retention: how much of a sign-up address an instance keeps. Public: ENV `&str`, enum `EmailRetention`.
- `crates/op-web/src/routes/admin.rs`: Admin Routes - System Prompt Editor and Configuration Public: fn `admin_routes`, struct `SystemPromptResponse`, struct `CustomPromptResponse`, struct `SetCustomPromptRequest`, struct `SetCustomPromptResponse`, struct `TestPromptRequest`, struct `TestPromptResponse`, struct `AdminConfigResponse`.
- `crates/op-web/src/routes/chat.rs`: Chat API routes Public: struct `ChatRequest`, struct `ChatResponse`, fn `chat_message`.
- `crates/op-web/src/routes/llm.rs`: LLM API routes for provider and model management Public: struct `LlmStatusResponse`, struct `ModelsResponse`, struct `ModelInfo`, struct `ModelsQuery`, fn `get_llm_status`, fn `get_models`.
- `crates/op-web/src/routes/mod.rs`: API routes and route handlers Public: mod `admin`, mod `chat`, mod `llm`, fn `create_router`.
- `crates/op-web/src/sse.rs`: Leftover HTTP SSE framing (`GET /api/events`). Live schema/state belongs to Public: fn `sse_plugin_allowlist`, struct `SseEventBroadcaster`, struct `SseEvent`, fn `sse_handler`.
- `crates/op-web/src/state.rs`: Application State Public: fn `door_grpc_addr`, struct `GoogleOAuthConfig`, struct `UserApiCredentials`, struct `AppState`.
- `crates/op-web/src/state_manager_client.rs`: Plugin state client — routes reads/writes through the gRPC MutationEngine Public: fn `query_plugin_state`, fn `apply_plugin_state`, fn `call_plugin_method`.
- `crates/op-web/src/state_tree.rs`: Committed public state-tree reader. Public: struct `CommittedPluginState`, struct `CommittedStateTree`, fn `read_plugin`, fn `read_all`, fn `read_committed_tree`.
- `crates/op-web/src/users.rs`: Privacy Router User Storage — CozoDB backend. Public: struct `PrivacyUser`, struct `UserApiCredentials`, struct `MagicLink`, struct `UserStore`.
- `crates/op-web/src/websocket.rs`: WebSocket Handler for Real-time Chat Public: enum `WsMessage`, fn `websocket_handler`.
- `crates/op-web/src/wireguard.rs`: WireGuard Configuration Generation Public: type `WgKeyPair`, fn `generate_keypair`, struct `WgServerConfig`, fn `generate_client_config`, fn `generate_qr_code`.

## Path dependencies

- [op-agents](op-agents.md)
- [op-cozo-store](op-cozo-store.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-llm](op-llm.md)
- [op-mcp-aggregator](op-mcp-aggregator.md)
- [op-state-store](op-state-store.md)
- [op-tools](op-tools.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_web` rustdoc](../api/op_web/index.html).
The link works only after that build; `cargo doc` is not run by default.

