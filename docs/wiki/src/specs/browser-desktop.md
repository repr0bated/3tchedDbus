# Requirements — Browser Desktop — V1

Spec `browser-desktop`, source `.kiro/specs/browser-desktop/` (design.md, requirements.md, tasks.md).

## Introduction

**Status:** Approved by the owner, 2026-12-17. Spec ID: `browser-desktop`.
Approval covers the requirements and [design](design.md) work only. It does not grant access, change a running identity or authorize deployment.

## Design sections

- Decision
- Architecture and trust boundaries
- Connection and admission (R1, R2, R6)
- Workspace ownership (R2, R5)
- State and revocation model (R1, R4–R6)
- Display transport (R3, R5)
- Browser and input behavior (R3–R5)
- Failures, deadlines and privacy (R1–R6)
- Validation and release boundaries

## Tasks: 0 of 27 done

Open tasks (first line of each, up to 20):

- 1. Declare the sealed `browser_desktop.open` operation.
- 2. Preserve proof of the accepted browser stream through a TLS upgrade.
- 3. Bind a prepared mounted call to that exact carrier.
- 4. Give the guest agent a restricted, pollable guard descriptor.
- 5. Admit only the current human login and atomically claim its workspace.
- 6. Revoke active claims without waiting for another operation.
- 7. Complete the tracked handoff without holding the execution gate open.
- 8. Publish private lifecycle state and redact diagnostic paths.
- 9. Package the optional headless display and XFCE unit group.
- 10. Authenticate the guest door and transfer only the bound resource.
- 11. Start or reuse only the designated workspace.
- 12. Track guest readiness, lock transitions and workspace lifetime.
- 13. Implement the bounded desktop record codec.
- 14. Restrict the WebSocket upgrade to the mounted workspace origin.
- 15. Connect the door, mounted receipt and guest agent.
- 16. Capture changed tiles and the pointer inside the admitted guest.
- 17. Bound frame delivery and detect silent disconnects.
- 18. Decode and present complete, current frames only.
- 19. Register a trusted view-only desktop surface and accessible controls.
- 20. Switch backgrounds without remounting the conversation.

