# Requirements — Browser Desktop — V1

Spec `browser-desktop`, source `.kiro/specs/browser-desktop/` (design.md, requirements.md, tasks.md).

## Introduction

**Status:** Revised for owner review, 2026-12-17. Spec ID: `browser-desktop`.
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

## Tasks: 0 of 38 done

Open tasks (first line of each, up to 20):

- 1. Define the sealed mode and desktop operations.
- 2. Carry the provisioning choice through the active human owner.
- 3. Persist initial policy and subsequent revisions atomically.
- 4. Expose the provisioning switch to authorized operators.
- 5. Preserve exact mounted-stream provenance through TLS upgrade.
- 6. Bind the prepared call to one live carrier.
- 7. Implement a restricted, pollable guard descriptor.
- 8. Gate admission on the current human, policy and single-viewer claim.
- 9. Reserve host capacity before expensive work.
- 10. Fence grants, mode changes and native ownership loss immediately.
- 11. Complete a short tracked handoff and publish private lifecycle state.
- 12. Resolve the real Gnoppix session without selecting a desktop brand.
- 13. Activate an isolated guest agent through a restricted D-Bus handoff.
- 14. Start only the guest's approved installed session and observe its lifetime.
- 15. Implement the authorized `set_mode` mutation and stop confirmation.
- 16. Stop only the confirmed managed desktop and report actual completion.
- 17. Add the post-provision workspace setting and safe recovery UI.
- 18. Reconcile resident and pending charges after failure or restart.
- 19. Implement the shared bounded desktop wire format.
- 20. Restrict the WebSocket upgrade to the mounted workspace origin.

