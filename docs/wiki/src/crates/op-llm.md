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

