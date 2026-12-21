# identity-chat-interface

Spec `identity-chat-interface`, source `.kiro/specs/identity-chat-interface/` (design.md, records, requirements.md, tasks.md, tasks.meta.json).

## Introduction

This spec covers one general, identity-neutral chat interface for any sealed
op-dbus identity (any Branch: the main 3tched identity, 3tchedW3, subsidiary
identities and future ones), built in the hackathon repository
sealed identity it runs as. Identity, grants and capabilities, tools and audit
all come from that identity's own mounted 3tchedFS namespace. Nothing in the
interface is hard-coded to one Branch; per-Branch values are supplied as
Identity_Profile data or discovered at runtime.

The interface uses the Vercel Chat SDK and the Vercel AI SDK, and it
integrates with three pre-existing op-dbus subsystems:

- grants and capabilities (each sealed method's `required_capability`, enforced
  by the bridge per call);
- the execution tracker (`crates/op-execution-tracker/src/record.rs`:
  `ExecutionRecord.prev_hash`, `hash_execution`, `verify_integrity`);
- the `identity_sled` plugin
  (`crates/op-plugins/src/state_plugins/identity_sled.rs`: `get_own_identity`,
  `get_identity`, `get_session_history`, `record_session_event`,
  `touch_session`, `refresh_credential` and related methods).

Rename note (2026-11-08): this spec was previously named `w3-chat-interface`
and scoped to the 3tchedW3 cockpit. Following the owner decision of
2026-11-08 ("The chat interface should not be W3-specific; it should be
general for all branches"), it was renamed to `identity-chat-interface` and
generalized. Its `.config.kiro` is unchanged.

Language rule (owner, 2026-11-09): everything is built as Rust crates
except the browser chat interface (the Chat_UI) and the Canvas, which are
TypeScript/Svelte. The Chat_Route is Rust, in `crates/op-chat-interface`
(supersedes decision (C) below). Every change to op-dbus, 3tchedFS
(`crates/_3tched-fs`), op-grpc-bridge and the `json_render_*` plugins is
Rust (Requirement 2.8). Where server-side Vercel SDK or `svelte/compiler`
use assumed a TypeScript Chat_Route, see `design.md` B-33.

Placement for the 3tched_Identity (owner, 2026-11-09: "vps"): its Chat_Route
runs on the VPS host (the Host_Dashboard Deployment_Target), not inside the
Cockpit. Its identity is what `identity_sled.get_own_identity` returns
through the mounted views; the container's identity lives in the mounted

## Requirements (34)

- Requirement 1: Discovery before reliance
- Requirement 2: Fresh, separable Svelte interface
- Requirement 3: Chat SDK and AI SDK pinning
- Requirement 4: Identity binding
- Requirement 5: Credential handling
- Requirement 6: Capability-derived tool registry — **RETIRED (owner, 2026-11-09). DO NOT IMPLEMENT.**
- Requirement 7: Grant immutability and denial handling
- Requirement 8: Tool-call validation and execution
- Requirement 9: Mutation confirmation
- Requirement 10: Execution tracker linkage and chain verification
- Requirement 11: Committed state as display authority
- Requirement 12: Model and provider decisions
- Requirement 13: Transport and route placement
- Requirement 14: Untrusted content handling
- Requirement 15: Error states
- Requirement 16: Accessibility
- Requirement 17: Live-change gate, build and checks
- Requirement 18: Status, provenance and commits
- Requirement 19: Identity-neutral configuration
- Requirement 20: Multi-Branch isolation
- Requirement 21: Legacy chat removal
- Requirement 22: Control-plane identity uses the new chat
- Requirement 23: Per-plugin Plugin_Feeds
- Requirement 24: SHM_State as the single source of truth
- Requirement 25: Gating of every Plugin_Feed
- Requirement 26: Plugin_Feed delivery over the Chat_Link
- Requirement 27: Plugin_Feeds carry no authority
- Requirement 28: Server-side credential check of Plugin_Feed_Messages
- Requirement 29: EMQX approval recorded, EMQX not used
- Requirement 30: Local FUSE file I/O for every op-dbus call
- Requirement 31: FUSE-first path selection
- Requirement 32: Vercel SDK browser integration over gRPC-Web
- Requirement 33: Generated UI elements at runtime
- Requirement 34: Exchange point, chat-mode storage routing and the control-plane chatbot (owner, 2026-11-22)

## Design sections

- Overview
- Pinned sources read for this design
- Architecture
- Components and Interfaces
- Data Models
- Decisions register
- Blocker register
- Correctness Properties
- Error Handling
- Testing Strategy
- Security Considerations
- Exchange Point and chat-mode storage routing (owner, 2026-11-22)
- Status

## Tasks: 0 of 23 done

Open tasks (first line of each, up to 20):

- 1. Read-only discovery and records
- 2. Project scaffold and shared types
- 3. Secret_Guard
- 4. Profile_Loader and ChatMode resolution
- 5. Schema_Validator
- 6. Tool_Registry with dual-view derivation — **RETIRED (owner, 2026-11-09). DO NOT IMPLEMENT.**
- 7. Tool_Call status machine and Partitioned_Store
- 8. Confirmation_Gate
- 10. Tool_Executor and identity binder against a fake two-view adapter
- 11. Chain_Verifier
- 12. Model_Context_Builder
- 14. Chat_Route wiring behind `ChatRouteHost` with the in-process harness
- 15. Chat_UI for the backend contract (UI LAST: after backend, transport and model-selection wiring)
- 16. Repository checks
- 18. Provenance and status records
- 19. Blocked integration tasks (proposed status until each gate clears)
- 20. Cut the `ctl_plane_chatbot` coupling to `chat_router` in op-dbus
- 21. Remove legacy chat code (one claim per inventory item)
- 22. Cut the control-plane identity over to the new Chat_Interface (BLOCKED: Owner_Authorization, tasks 20 and 21, 19.9, 19.10, B-01 or B-02)
- 24. Gate schema and state visibility in the 3tchedFS mount (D-48; owner, 2026-11-09: "fuse it is")

