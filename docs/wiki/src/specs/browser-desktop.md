# Requirements — Browser Desktop — V1

Spec `browser-desktop`, source `.kiro/specs/browser-desktop/` (design.md, requirements.md, tasks.md).

## Introduction

**Status:** Approved 2026-12-17. Spec ID: `browser-desktop`.
This revision supersedes the XFCE-only assumption in the unshipped V1.
It does not grant access, change a running identity or authorize deployment.

## Design sections

- Decision
- Architecture and trust boundaries
- Provisioning and the Desktop switch (R7)
- Capacity and isolation (R8)
- Connection and admission (R1, R2, R6)
- Resolve the installed workspace (R2, R5)
- State and revocation model (R1, R4–R6)
- Display transport (R3, R5)
- Browser and input behavior (R3–R5)
- Failures, deadlines and privacy (R1–R6)
- Validation and release boundaries

## Tasks: 11 of 38 done

Open tasks (first line of each, up to 20):

- 11. Complete a short tracked handoff and publish private lifecycle state.
- 12. Resolve the real Gnoppix session without selecting a desktop brand.
- 13. Activate an isolated guest agent through a restricted D-Bus handoff.
- 14. Start only the guest's approved installed session and observe its lifetime.
- 15. Implement the authorized `set_mode` mutation and stop confirmation.
- 16. Stop only the confirmed managed desktop and report actual completion.
- 17. Add the post-provision workspace setting and safe recovery UI.
- 18. Reconcile resident and pending charges after failure or restart.
- 20. Restrict the WebSocket upgrade to the mounted workspace origin.
- 21. Connect the door, mounted receipt and guarded agent.
- 22. Capture a verified native X11 screen.
- 23. Capture an authorized Wayland monitor through the portal.
- 24. Normalize and encode frames under the viewer budget.
- 25. Bound delivery and detect silent disconnects.
- 26. Decode and present complete current frames only.
- 27. Register a trusted view-only desktop surface.
- 28. Switch the existing background without remounting chat.
- 29. Close the view-only lifecycle through reattachment.
- 30. Enforce the focus handshake and validate batches in the guest.
- 31. Implement X11 control and safe release.

