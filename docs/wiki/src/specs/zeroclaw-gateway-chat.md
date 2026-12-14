# Chat through the ZeroClaw gateway, tools through a per-identity MCP endpoint — V1

Spec `zeroclaw-gateway-chat`, source `.kiro/specs/zeroclaw-gateway-chat/` (builtin-tools-zeroclaw-0.8.4.txt, design.md, inventory-chat-router.md, requirements.md, tasks.md).

**Status:** ACCEPTED (owner answers and "i trust your judgement", 2026-12-06). Nothing here authorizes a seal, reseal, grant change, live config edit, service restart or release.

## Introduction

Chat today reaches model providers through `chat_router`: the bridge reads
provider secrets from the sealed `chat_router` schema and calls providers over
its own HTTPS stack (`runtime_agent_provider.rs`), or through ZeroClaw's
patched one-prompt `?stateless_generation=1` mode. The `chat_router` plugin
has failed every native op since 2026-12-03 and its pin blocks reseals.

The owner's direction:
1. Remove `chat_router` entirely. Chat reaches providers the way ZeroClaw
   does, through ZeroClaw's own provider connection.
2. Rebuild chat on the Vercel AI SDK and Chat SDK, with tokens streaming
   through 3tchedFS.
3. The mode, provider and model pickers are a surface in the schema, shown in
   the UI.
4. No ZeroClaw patching: "it should work the same way for any client through
   gateway mode".
5. ZeroClaw is the MCP client for tools; the MCP server is ours, one per
   identity (owner chose ZeroClaw MCP over the AI SDK MCP client).
6. No gateway token: the WireGuard key, OIA1 and SID1 already authenticate.
7. Every turn already has a receipt in the snowball; do not add another.
8. JEV only decides whether each message is appropriate, authorized and safe.
9. There is no canvas. The chatbot's interface is the canvas: the chatbot
   renders its own interface, and the user can say "render a view of …"
   (owner, 2026-12-06; also 2026-11-22: "the chatbot is the canvas … not a
   separate canvas next to a chat").

## Requirements (9)

- Requirement 1: Unpatched gateway, no token (`gateway-config`)
- Requirement 2: Identity agents without built-in tools (`gateway-config`)
- Requirement 3: Bridge as a `/ws/chat` client (`gateway-chat`)
- Requirement 4: Per-identity MCP endpoint (`identity-mcp`)
- Requirement 5: Tool calls run as the identity (`identity-mcp`)
- Requirement 6: JEV admits messages, nothing else (`jev-gate`)
- Requirement 7: Mode, provider and model as a schema surface (`picker-surface`)
- Requirement 8: The chatbot renders its own interface (`chat-ui`)
- Requirement 9: Remove `chat_router` (`chat-router-removal`)

## Design sections

- Overview
- D1. Gateway configuration (`gateway-config`, Req 1–2)
- D2. Chat turn (`gateway-chat`, Req 3)
- D3. Identity MCP endpoint (`identity-mcp`, Req 4–5)
- D4. JEV gate (`jev-gate`, Req 6)
- D5. Picker surface (`picker-surface`, Req 7)
- D6. The chatbot renders its interface (`chat-ui`, Req 8)
- D7. `chat_router` removal (`chat-router-removal`, Req 9)
- Error handling
- Testing (run only on owner request, per AGENTS.md)
- File changes summary
- Security considerations
- Decisions (owner delegated to the implementer, 2026-12-06: "i trust your judgement")

## Tasks: 7 of 18 done

Open tasks (first line of each, up to 20):

- 2. Unpatched build (Req 1.1, 1.5; D1.1)
- 5. Identity MCP endpoint skeleton (Req 4.1–4.2; D3.1–D3.3)
- 6. Tool list and resources (Req 4.3–4.6; D3.4, D3.6)
- 7. Tool call through `Runtime::call`, with JEV (Req 5, 6; D3.5, D4)
- 10. Picker on `threetched` (Req 7; D5)
- 11. Chatbot-rendered interface (Req 8; D5.2, D6)
- 11b. 3tched.com chat off `chat_router` and `chat_response` (Req 3.1, 7;
- 11c. Token-less gateway client for cron (Req 1.3; D7)
- 12. Remove `chat_router` (Req 9.1–9.4; D7)
- 13. Release (Req 1, 9.5–9.6) — **LIVE**, normal release path only
- 14. Close out

