# Linux desktop integration — V1 requirements

Spec `linux-desktop-integration`, source `.kiro/specs/linux-desktop-integration/` (requirements.md).

## Introduction

##### Objective

I use 3tched chat on my Gnoppix desktop. When I ask “Pause my player,” the player in front of me pauses. I can resume it myself and ask the chatbot what it is doing. Its answer reflects the change I made locally. I can keep using my desktop when the connection drops.

From the same Linux session I can ask “Is my backend service running?”, inspect an authorized service, start it if permitted and see whether its process started. I can distinguish a change on the backend from a change to an application on my desktop before I act.

The container is my identity. The desktop is where I see and use my applications. The pilot runs XFCE and the applications on a separate Gnoppix VPS, with the identity container and 3tched backend on antix1. The same contract must work on a physical Linux installation. A presentation console is outside the 3tched display path. Any administrative powers it grants count when assessing the governance boundary in Requirement 8.

##### Scope and relationship to existing work

Native Linux is the proposed primary desktop path, with Gnoppix XFCE first. [Browser Desktop V1](../browser-desktop/requirements.md) remains a secondary option for an identity that needs a streamed guest workspace. The native path requires no per-identity guest display, capture or encoder. It makes no capacity claim about the backend or the user's Linux machine.

The proposed delivery order separates browser access from local integration. Neither stage by itself establishes management of the Linux machine.

1. Open [container chat](../container-chat/requirements.md) and administer the backend from a Linux browser without a native agent. The first pilot check is a real chat turn from the Gnoppix browser through the identity door. This has not been demonstrated on the separate VPS.
2. Enable native app control with the desktop user's consent and the sealed player methods. Keep one active **native** session per identity. An independently authorized streamed workspace may coexist.

[Browser Desktop tasks 22–38](../browser-desktop/tasks.md) remain on that project's list. Defer their delivery until after the native pilot unless the owner reprioritizes them. They are neither prerequisites nor acceptance criteria for this feature.

##### Pilot setup

- `gnoppix-dev` is the proposed label for the separate XFCE machine. It is not a verified hostname or an identity selector. Use the existing WireGuard and Decoy login for the Gnoppix evaluation identity (`gnoppix-demo`), then open `https://my.perspective.3tched.com/`. The expected destination is that identity's one active, anchored container on antix1 as resolved from the committed sled at login. The label is for the operator only. Record a redacted route and chat receipt for acceptance. No hostname, identity binding, grant or successful route is assumed from this draft.
- Use an installed MPRIS player with a locally chosen sample and a second supported instance for ambiguity cases. For isolation cases use a second, separately authorized test identity with its own session. Supply only an opaque reference from the first session to the second. Never copy credentials or act as another user.
- Reserve `op-desktop-pilot` as a proposed noncritical host runit test service in an isolated pilot environment. It must have no production dependents and an approved installed definition. If it is absent, mark lifecycle acceptance blocked. Do not select a live service as a replacement.

**Governance is the condition for calling a Linux installation managed by 3tched.** If the desktop user can repeat a denied system change as root outside 3tched, the machine is unmanaged. Chat and permitted backend administration can still be used from an unmanaged machine. The managed Gnoppix pilot must meet Requirement 8 before it can ship as managed.

##### Outside V1

Shared desktops, simultaneous control of multiple devices, general shell access, arbitrary input injection, file synchronization and remote display transport are separate features. Backend service management excludes forced stops, enablement, changing installed definitions and application readiness or health checks. The pilot requires neither installation on the owner's laptop nor changes to the existing Gnoppix identity container's graphics configuration.

##### Terms

- **Unanchored** means the committed identity sled lacks a session origin, a nonzero arrival timestamp or the ledger chain head recorded at arrival. The existing [sled predicate](../../../crates/op-plugins/src/state_plugins/identity_sled.rs) and [session checks](../../../crates/op-grpc-bridge/src/sid1_checks.rs) remain authoritative. A valid anchor alone does not establish an active route.
- **Desktop agent** is the local desktop integration component running as the graphical session user. It enforces consent, observes supported apps and carries out admitted operations. Only native app integration needs it.
- **Target reference** means an opaque reference to one app instance within one admitted identity and graphical session. It expires with that association or instance and conveys no authority by itself.
- **Authorized administrator** means an identity currently granted the requested backend operation on the specific resource. A **desktop-only user** has local app permissions and no backend administration grants. Neither a Linux account name nor a role label grants access.
- **Stale** means an observation no longer covers the current resource or session, has been superseded or predates a change or disconnect for which no fresh read has succeeded.
- **Disruptive** means an operation that can interrupt service, change backend availability or alter or discard user work. Both backend start and stop and all privileged local changes count. Opening, activating, pausing and resuming a local player are reversible pilot actions.

