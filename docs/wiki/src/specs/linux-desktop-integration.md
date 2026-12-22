# Linux desktop integration — V1 requirements

Spec `linux-desktop-integration`, source `.kiro/specs/linux-desktop-integration/` (requirements.md).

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

##### Pilot setup

- `gnoppix-dev` is the proposed label for the separate XFCE machine. It is not a verified hostname or an identity selector. Use the existing WireGuard and Decoy login for the Gnoppix evaluation identity (`gnoppix-demo`), then open `https://my.perspective.3tched.com/`. The expected destination is that identity's one active, anchored container on antix1 as resolved from the committed sled at login. The label is for the operator only. Record a redacted route and chat receipt for acceptance. No hostname, identity binding, grant or successful route is assumed from this draft.
- Use an installed MPRIS player with a locally chosen sample and a second supported instance for ambiguity cases. For isolation cases use a second, separately authorized test identity with its own session. Supply only an opaque reference from the first session to the second. Never copy credentials or act as another user.
- Reserve `op-desktop-pilot` as a proposed noncritical host runit test service in an isolated pilot environment. It must have no production dependents and an approved installed definition. If it is absent, mark lifecycle acceptance blocked. Do not select a live service as a replacement.

**V1 governance covers the running Linux installation.** If the desktop user can repeat a denied system change through another privilege path inside that OS, it fails Requirement 8. Chat and permitted backend administration remain usable from an unmanaged installation.

##### Outside V1

Shared desktops, simultaneous control of multiple devices, general shell access, arbitrary input injection, file synchronization and remote display transport are separate features. Backend service management excludes forced stops, enablement, changing installed definitions and application readiness or health checks. The pilot requires neither installation on the owner's laptop nor changes to the existing Gnoppix identity container's graphics configuration.

##### Future development

Physical machine trials, Secure Boot and signing-key management, TPM-backed disk encryption, firmware and bootloader restrictions, external boot controls, measured boot, remote attestation and separate recovery-custodian policies are outside V1. The pilot assumes a trusted installation at startup. It makes no claim to detect or prevent offline disk changes, provider rescue access or replacement of the OS.

##### Terms

- **Unanchored** means the committed identity sled lacks a session origin, a nonzero arrival timestamp or the ledger chain head recorded at arrival. The existing [sled predicate](../../../crates/op-plugins/src/state_plugins/identity_sled.rs) and [session checks](../../../crates/op-grpc-bridge/src/sid1_checks.rs) remain authoritative. A valid anchor alone does not establish an active route.
- **Desktop agent** is the local desktop integration component running as the graphical session user. It enforces consent, observes supported apps and carries out admitted operations. Only native app integration needs it.

