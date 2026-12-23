# Linux desktop integration — V1 requirements

Spec `linux-desktop-integration`, source `.kiro/specs/linux-desktop-integration/` (design.md, requirements.md, tasks.md).

## Introduction

##### Objective

I use 3tched chat on my Gnoppix desktop. When I ask “Pause my player,” the player in front of me pauses. I can resume it myself and ask the chatbot what it is doing. Its answer reflects the change I made locally. I can keep using my desktop when the connection drops.

From the same Linux session I can ask “Is my backend service running?”, inspect an authorized service, start it if permitted and see whether its process started. I can distinguish a change on the backend from a change to an application on my desktop before I act.

The container is my identity. The desktop is where I see and use my applications. The first demonstration runs XFCE and the applications on a separate Gnoppix VPS, with the identity container and 3tched backend on antix1. The integration uses Linux session and service interfaces so the same workflow can be tried later on a physical installation. V1 governs privileged changes inside the running OS.

##### Scope and relationship to existing work

Native Linux is the proposed primary desktop path, with Gnoppix XFCE first. [Browser Desktop V1](../browser-desktop/requirements.md) remains a secondary option for an identity that needs a streamed guest workspace. The native path requires no per-identity guest display, capture or encoder. It makes no capacity claim about the backend or the user's Linux machine.

The proposed delivery order separates browser access from local integration. Neither stage by itself establishes management of the Linux machine.

1. Open [container chat](../container-chat/requirements.md) and administer the backend from a Linux browser without a native agent. The first pilot check is a real chat turn from the Gnoppix browser through the identity door. This has not been demonstrated on the separate VPS.
2. Enable native app control with the desktop user's consent and the sealed player methods. Keep one active **native** session per identity. An independently authorized streamed workspace may coexist.

[Browser Desktop tasks 22–38](../browser-desktop/tasks.md) remain on that project's list. Defer their delivery until after the native pilot unless the owner reprioritizes them. They are neither prerequisites nor acceptance criteria for this feature.

##### Where an operation executes

The identity sled answers **who is calling**. The sealed operation, its admitted scope and the current resource binding determine **where the effect occurs**. There is one login and one initiating identity. The Linux installation is a resource. Its executor never receives a user identity, a second sled entry or independent permission to call other methods.

| Requested operation | Where the work happens | What fixes the destination |
|---|---|---|
| Login handoff and 3tched operation discovery | The identity container's door and its mounted 3tchedFS | The existing verified login and committed sled binding |
| Policy, admission and completion | The 3tched bridge on antix1 | The original caller, sealed method, current grants and execution tracker |
| `media_player` discovery, status and actions | The desktop agent on the Linux machine, using the active graphical user's session bus | The current native session association and verified player owner or approved launch reference |
| `linux_desktop` privileged service operations | The protected executor on the managed Linux installation, using its local system supervisor | The approved installation and executor binding in 8.3a, independent of the desktop agent |
| Backend `service` operations in this pilot | The host service adapter on antix1, using host runit | A host-scoped route, host resource authority and the method grant in 7.1a–b |
| Existing subsidiary `service` operations | The subsidiary's own guest supervisor | The committed subsidiary binding. These operations cannot administer the host. |
| `browser_desktop` capture and input | The streamed guest workspace, when available | Its own guest admission and session, never the native desktop association |

##### Pilot setup

- **`gnoppix-demo` is the non-subsidiary human identity for the pilot.** Its one container is the requesting identity for chat, native control and authorized host administration. Subsidiary workflows are outside the demo. No second identity, role switch or borrowed control-plane authority is required.
- `gnoppix-dev` is the proposed label for the separate XFCE machine. Use the existing WireGuard and Decoy login, then open `https://my.perspective.3tched.com/`. The committed sled must resolve to the one active, anchored demo container on antix1. Neither label selects a route. Record redacted evidence of the committed binding, non-subsidiary admission and a successful chat turn. If the records indicate subsidiary scope or are inconsistent, report a pilot setup mismatch. Do not change the identity or bypass admission.
- For positive host acceptance, `gnoppix-demo` must hold the host resource grant for `antix1` and `op-desktop-pilot` plus the applicable method grants under 7.1b. This defines the required setup. The current binding, grants and route have not been verified on the live system.
- Use an installed MPRIS player with a locally chosen sample and a second supported instance for ambiguity cases. For isolation cases use a second, separately authorized test identity with its own session. Supply only an opaque reference from the first session to the second. Never copy credentials or act as another user.

## Design sections

- Overview and architecture
- 1. Login, discovery and the user interface (R1, R2.3, R3, R5)
- 2. One admission decision and one execution location (R5, R7, R8.3)
- 3. Linux connections through the identity door (R2, R5, R8)
- 4. Native app integration (R2–R4, R6)
- 5. Managed Linux enforcement (R8)
- 6. Host service provider (R7)
- 7. State, evidence and failure handling (R5–R8)
- 8. Data models
- 9. Testing strategy and release boundaries
- 10. Assumptions and open questions

## Tasks: 7 of 30 done

Open tasks (first line of each, up to 20):

- 8. Complete the confirmation flow across both repositories.
- 9. Separate receipt recovery from authorized state observation.
- 10. Add the independent host service read.
- 11. Migrate lifecycle status atomically across every consumer.
- 12. Constrain pilot lifecycle effects inside the runit provider.
- 13. Deliver agent-free backend administration in chat and controls.
- 14. Implement one bounded provider codec and signature input.
- 15. Bind both provider channels to the real door connection.
- 16. Verify the graphical agent before admitting the connector.
- 17. Make disablement durable without persisting permission.
- 18. Expose access state and enforce one live app operation.
- 19. Seal the six typed player operations.
- 20. Discover eligible players and observe current state locally.
- 21. Operate the selected player without toggles or duplicate launches.
- 22. Connect native chat and controls to the same admitted operations.
- 23. Package the optional desktop integration for Gnoppix.
- 24. Seal the four fixed-target local system operations.
- 25. Define the protected installation baseline and recovery boundary.
- 26. Implement independent boot enforcement and fresh signed evidence.
- 27. Restrict local service reads and effects to the fixed systemd unit.

