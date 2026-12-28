# ai-sdk-door-adapter

Spec `ai-sdk-door-adapter`, source `.kiro/specs/ai-sdk-door-adapter/` (design.md, requirements.md, tasks.md).

## Introduction

The 3tched UI (SvelteKit, @ai-sdk/svelte) chat has no working reply path. The existing `chat_response.submit_turn` method waits for a responder agent that does not exist, causing every message to time out with "unknown outcome". The demo path uses `chat_router.Chat`, which records a mutation per message.

This spec defines requirements for a new HTTP route on the existing 8090 door that accepts Vercel AI SDK chat requests and translates them into one admitted `threetched.agent` plugin call. The bridge handles the protocol translation, identity verification, and streaming response.

**Scope**: Bridge route, SSE stream encoder, UI transport adapter. No new services, ports, or control-plane mechanisms.

## Requirements (9)

- Requirement 1: HTTP Chat Route
- Requirement 2: Identity Verification
- Requirement 3: Single Dispatch
- Requirement 4: Streaming Response
- Requirement 5: Cancellation
- Requirement 6: One Mutation Per Message
- Requirement 7: UI Transport Adapter
- Requirement 8: Owner-Approved Grant Change
- Requirement 9: Non-Negotiable Constraints

## Design sections

- Overview
- Architecture
- Design Details
- File Changes Summary
- Security Considerations
- Components and Interfaces
- Data Models
- Error Handling
- Testing Strategy
- Correctness Properties

## Tasks: 0 of 13 done

Open tasks (first line of each, up to 20):

- 1. Claim work in HANDOFF.md (Required) — Add a row to Active work table before any edits. File: `/srv/git/odbus-verified/HANDOFF.md`
- 2. Create SSE stream encoder module (Required) — Create `crates/op-grpc-bridge/src/ai_chat_stream.rs` with `UiMessageStreamEncoder` struct. Methods: start, text_start, ...
- 3. Create AI chat route handler (Required) — Create `crates/op-grpc-bridge/src/ai_chat_route.rs`. Define `ChatRequest` struct. Implement identity extraction from OIA1/SID1 ...
- 4. Register route in server (Required) — Edit `crates/op-grpc-bridge/src/server.rs`. Add module declarations. Add `.route("/chat/ai", post(ai_chat_route::handler))` beside `/mqtt`.
- 5. Update lib.rs exports (Required) — Edit `crates/op-grpc-bridge/src/lib.rs`. Add `pub mod ai_chat_route; pub mod ai_chat_stream;`
- 6. Build bridge (Required) — Run `cargo build --release -p op-grpc-bridge`. If schema changed, use workspace build and `opblob seal-plugins`.
- 7. Update UI transport (Required) — Edit `/srv/git/3tched.com/src/svelte/session-chat-transport.ts`. Replace session-based transport with `DefaultChatTransport` pointing at new ...
- 8. Remove demo chat path (Required) — Edit `/srv/git/3tched.com/src/chat/door-chat-adapter.ts`. Remove `chat_router.Chat` call from submit() method (reference commit 5a935be).
- 9. Build UI (Required) — Run `cd /srv/git/3tched.com && LANDING=prod VITE_OPDBUS_DOOR=https://10.0.0.2:8090 npm run publish:op-web`
- 10. Document grant change (Required) — In `/srv/git/odbus-verified/HANDOFF.md`, document grant for identity `c9bdf32e-811d-2495-b688-277c9e5c4d36` with capability ...
- 11. Deploy (Required) — Run `OP_PERSISTED_CATALOG_SOURCE=/var/tmp/release-catalog-20261101-b nohup ./activate-golden.sh > /var/tmp/ai-sdk-door-activate.receipt.log 2>&1 &`
- 12. Verify acceptance criteria (Required) — Test: authenticated request streams deltas; unauthenticated gets 401; bridge log shows one dispatch; UI shows reply at ...
- 13. Update HANDOFF.md completion (Required) — Add handoff entry with commits, release ID, evidence, and limitations.

