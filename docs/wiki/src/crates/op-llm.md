# op-llm

> LLM provider integration with dynamic model discovery for HuggingFace

| | |
|---|---|
| Path | `crates/op-llm` |
| Package | `op-llm` |
| Workspace member | yes |
| Source lines | 8617 |
| Entry | `crates/op-llm/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-llm: Multi-Provider LLM Integration

#### Supported Providers & Endpoints

| Provider | Base URL | Auth Method |
|----------|----------|-------------|
| Antigravity | Gemini API | Headless OAuth (captured from IDE) |
| Gemini | `https://generativelanguage.googleapis.com/v1beta` | API Key or OAuth |
| Anthropic | `https://api.anthropic.com/v1` | `x-api-key: {KEY}` |
| Perplexity | `https://api.perplexity.ai` | `Bearer {KEY}` |
| HuggingFace | `https://api-inference.huggingface.co` | `Bearer {HF_TOKEN}` |

#### Authentication

##### Option 1: Antigravity Headless (Recommended for Enterprise)
```bash
### Start Antigravity service
sudo systemctl start antigravity-display antigravity-vnc

### Connect via VNC and login once
vncviewer localhost:5900

### Extract token
./scripts/antigravity-extract-token.sh

### Configure
export GOOGLE_AUTH_TOKEN_FILE=~/.config/antigravity/token.json
export LLM_PROVIDER=antigravity
```

##### Option 2: API Keys
```bash
export GEMINI_API_KEY=xxx           # Google Gemini  
export ANTHROPIC_API_KEY=sk-xxx     # Anthropic Claude
export PERPLEXITY_API_KEY=pplx-xxx  # Perplexity
export HF_TOKEN=hf_xxx              # HuggingFace
```

## Top-level modules (18)

`anthropic`, `antigravity`, `assistant`, `chat`, `factory`, `gcloud_adc`, `gemini`, `gemini_cli`, `graph_turn_manager_tests`, `graph_turn_reminder`, `headless_oauth`, `huggingface`, `openclaw`, `perplexity`, `provider`, `pty_bridge`, `salad`, `schema`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-llm/src/anthropic.rs`: Anthropic Claude API Client Public: mod `endpoints`, struct `AnthropicClient`.
- `crates/op-llm/src/antigravity.rs`: Native Google/Antigravity provider and its durable control-plane owner. Public: struct `AntigravityRuntimeConfig`, struct `GoogleCredentialOwner`, fn `google_credential_owner`, fn `auth_status_for_config`, fn `load_runtime_config_from`, fn `load_runtime_config`, fn `configure_runtime_with_documents`, fn `configure_safety_with_documents`, fn `record_usage_with_documents`, fn `usage_report_with_documents`, fn `usage_report`, fn `bridge_status_with_config`, and 4 more.
- `crates/op-llm/src/assistant.rs`: Assistant LLM Provider (Thin Wrapper) Public: struct `AssistantProvider`.
- `crates/op-llm/src/chat.rs`: Chat Manager - Manages provider switching and chat sessions Public: struct `ChatManager`.
- `crates/op-llm/src/factory.rs`: Factory LLM Provider Public: struct `FactoryProvider`.
- `crates/op-llm/src/gcloud_adc.rs`: Google Cloud ADC Provider - Uses gcloud application-default credentials Public: struct `GCloudADCProvider`.
- `crates/op-llm/src/gemini_cli.rs`: Gemini CLI Integration via PTY Bridge Public: struct `GeminiCliProvider`, fn `create_gemini_cli_provider`, fn `create_gemini_cli_provider_with_webhook`.
- `crates/op-llm/src/gemini.rs`: Google Gemini API Client Public: mod `endpoints`, enum `GeminiAuth`, struct `ServiceAccountCredentials`, struct `OAuthCredentials`, enum `GeminiCategory`, struct `GeminiModel`, struct `GeminiClient`.
- `crates/op-llm/src/graph_turn_reminder.rs`: One lightweight reminder on each repository-managed inference request. Public: SYSTEM_GRAPH_TURN_REMINDER `&str`, fn `with_system_graph_reminder`.
- `crates/op-llm/src/headless_oauth.rs`: Headless OAuth Token Provider Public: struct `OAuthToken`, struct `HeadlessOAuthProvider`.
- `crates/op-llm/src/huggingface.rs`: HuggingFace LLM Provider with FORCED tool support Public: struct `HuggingFaceClient`.
- `crates/op-llm/src/lib.rs`: op-llm: Multi-Provider LLM Integration Public: mod `anthropic`, mod `antigravity`, mod `assistant`, mod `chat`, mod `factory`, mod `gcloud_adc`, mod `gemini`, mod `gemini_cli`, mod `graph_turn_reminder`, mod `headless_oauth`, mod `huggingface`, mod `openclaw`, and 6 more.
- `crates/op-llm/src/openclaw.rs`: OpenClaw LLM Provider Public: struct `OpenClawProvider`.
- `crates/op-llm/src/perplexity.rs`: Perplexity API Client Public: mod `endpoints`, struct `PerplexityClient`.
- `crates/op-llm/src/provider.rs`: LLM Provider Traits and Types Public: enum `ProviderType`, struct `ChatMessage`, struct `ToolCallInfo`, struct `ToolDefinition`, enum `ToolChoice`, struct `ChatRequest`, struct `TokenUsage`, struct `ProviderConfig`, struct `ChatResponse`, struct `ModelInfo`, type `BoxedProvider`, struct `ProviderCapabilities`, and 2 more.
- `crates/op-llm/src/pty_bridge.rs`: PTY Authentication Bridge Public: struct `AuthRequirement`, enum `AuthType`, struct `PtyExecutionResult`, trait `AuthNotificationHandler`, struct `PtyAuthBridge`, struct `WebhookNotificationHandler`, struct `LogNotificationHandler`.
- `crates/op-llm/src/salad.rs`: Salad AI Gateway LLM Provider Public: struct `SaladProvider`.
- `crates/op-llm/src/schema.rs`: Provider and tool shapes shared with plugin schemas.

## Path dependencies

- [op-plugins](op-plugins.md)
- [op-state-store](op-state-store.md)

## Used by

- [op-chat](op-chat.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-web](op-web.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_llm` rustdoc](../api/op_llm/index.html).
The link works only after that build; `cargo doc` is not run by default.

