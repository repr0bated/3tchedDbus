# cockpit-container

Spec `cockpit-container`, source `.kiro/specs/cockpit-container/` (design.md, requirements.md, tasks.md).

## Introduction

This specification covers the existing main 3tched control-plane cockpit, its
main sealed identity, session, storage, grants, lifecycle, and integration with
the fresh identity-neutral chat interface specified in
`/srv/git/odbus-verified/.kiro/specs/identity-chat-interface/` (the canonical
copy; owner, 2026-11-09). The existing cockpit target name is
`3tchedCockpitBot` (owner rename from `CockpitBot3tched`, 2026-11-09). This specification preserves that cockpit in place and does
not create another cockpit.

The main 3tched identity remains authoritative for the cockpit. The cockpit
uses the existing identity-bound container architecture, op-dbus,
`identity_sled`, 3tched-fs, the sealed catalog, the op-execution-tracker, and
the external host lifecycle interfaces as pinned dependencies. Implementation
may read those dependencies and use their existing interfaces. Implementation
may not copy or modify a pinned dependency except for (a) the clean-slate removal
of legacy chat code and the required decoupling of `ctl_plane_chatbot`, under
and (b) gating schema and state visibility in 3tched-fs and op-grpc-bridge so a
caller sees only what it holds grants for (identity-chat-interface `design.md`
D-48, task 24), under the owner's 2026-11-09 permission to change
`/srv/git/odbus-verified`. Deploying either remains a Live_Change.

Chat server placement (owner, 2026-11-09: "vps"): the Chat_Interface server
(the Rust Chat_Route in `crates/op-chat-interface`) for the 3tched_Identity runs
on the VPS host, not inside the Cockpit. It reaches op-dbus only through the
Mounted_Views, and its identity is the one `identity_sled.get_own_identity`
returns through them: the container's identity lives in the mounted
`identity_sled` (owner, 2026-11-09), with no separate binding. The browser
reaches it on the host (identity-chat-interface Requirement 32.8). The Cockpit
gains no listener, host channel or network surface from the chat
(Requirement 14).

The cockpit uses both mounted filesystem views at the same time:

- `/run/mounts/3tchedFS` exposes operations that run on 3tched code.
- `/run/mounts/threetchedFS` exposes operations that run on the ZeroClaw-derived
  executable `/usr/bin/threetched`.

Both views use the same 3tched-fs engine, sealed catalog, and identity
enforcement. The view for an operation is selected by what runs the operation.

## Requirements (23)

- Requirement 1: Preserve the existing cockpit and main identity
- Requirement 2: Establish source, projection, identity, and completion evidence
- Requirement 3: Preserve sealed identity and grants
- Requirement 4: Preserve both mounted views and strict routing
- Requirement 5: Use operation files as the only product call interface
- Requirement 6: Route every tool call through op-execution-tracker
- Requirement 7: Trace the complete tracked operation path
- Requirement 8: Require tracker, receipt, and authoritative state for completion
- Requirement 9: Handle unknown outcomes without bypass
- Requirement 10: Preserve storage and lifecycle invariants
- Requirement 11: Integrate the fresh chat interface without legacy chat code
- Requirement 12: Retain and decouple ctl_plane_chatbot
- Requirement 13: Preserve the threetched service boundary
- Requirement 14: Keep host access behind the mounted views
- Requirement 15: Exclude product MCP
- Requirement 16: Validate mutations and require confirmation
- Requirement 17: Handle denials as permission boundaries
- Requirement 18: Protect credentials and identity attribution
- Requirement 19: Authorize every live change
- Requirement 20: Verify mounted-view deployment from inside the cockpit
- Requirement 21: Verify clean-slate cutover and remaining functionality
- Requirement 22: Report implementation status by evidence stage
- Requirement 23: Keep changes scoped and dependencies pinned

## Design sections

- Repository relocation and integration decision
- Overview
- Research Findings and Design Decisions
- Architecture
- Storage Architecture
- Components and Interfaces
- Data Models
- Correctness Properties
- Error Handling
- Testing Strategy

## Tasks: 0 of 16 done

Open tasks (first line of each, up to 20):

- 1. Establish evidence-record foundations and read-only discovery
- 2. Implement exact cockpit identity binding and preservation guards
- 3. Implement the strict dual-view catalog and grant registry
- 4. Implement the only permitted operation transport and completion evidence pipeline
- 5. Implement mutation, denial, unknown-outcome, and credential safety
- 6. Wire the fresh identity-neutral Chat_Interface into the cockpit
- 7. Implement storage and image provisioning
- 8. Implement storage and lifecycle preservation
- 9. Inventory clean-slate chat code and preserve non-chat boundaries
- 10. Retain and decouple ctl_plane_chatbot behind a dedicated authorization
- 11. Implement exact Owner_Authorization gates for every Live_Change
- 12. Remove confirmed legacy chat code behind its dedicated authorization
- 13. Author complete automated tests without executing them
- 13. Prepare and execute separately authorized reseal, deployment, restart, and cutover stages
- 15. Run mandatory deferred verification after authorized deployment
- 16. Close only the evidenced cockpit scope

