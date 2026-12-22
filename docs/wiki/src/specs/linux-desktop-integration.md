# Linux desktop integration — V1 requirements

Spec `linux-desktop-integration`, source `.kiro/specs/linux-desktop-integration/` (requirements.md).

## Introduction

##### Objective

I use 3tched chat on my Gnoppix desktop. When I ask “Pause my player,” the player in front of me pauses. I can resume it myself and ask the chatbot what it is doing. Its answer reflects the change I made locally. I can keep using my desktop when the connection drops.

From the same Linux session I can ask “Is my backend service running?”, inspect an authorized service, start it if permitted and see whether its process started. I can distinguish a change on the backend from a change to an application on my desktop before I act.

The container is my identity. The desktop is where I see and use my applications. The pilot runs XFCE and the applications on a separate Gnoppix VPS, with the identity container and 3tched backend on antix1. The same contract must work on a physical Linux installation. A remote console used to present the VPS is outside 3tched.

##### Scope and relationship to existing work

[Container chat](../container-chat/requirements.md) on Linux supports two independently authorized workflows. I can operate local applications and administer the 3tched backend through my identity's existing sealed operations. Backend administration remains usable with native application control disabled. [Browser Desktop V1](../browser-desktop/requirements.md) covers a different workspace, rendered in the container and streamed to a browser. Its policy, grants and lifecycle remain unchanged. Neither feature requires the other.

Proposed pilot assumptions for review are one active desktop session per identity and a media player with native D-Bus controls as the first application. The player name and available actions must come from the running desktop. These are acceptance examples, not evidence that a specific package or grant is installed.

Local Linux administration remains under the machine owner's control. I can administer the backend without local `sudo` rights and use `sudo` independently on my Linux machine without granting the chatbot administrative access.

##### Outside V1

Shared desktops, simultaneous control of multiple devices, general shell access, arbitrary input injection, file synchronization and remote display transport are separate features. Backend service management excludes forced stops, enablement, changing installed definitions and application readiness or health checks. The pilot requires neither installation on the owner's laptop nor changes to the existing Gnoppix identity container's graphics configuration.

##### Terms

- **Unanchored** means the committed identity sled lacks a session origin, a nonzero arrival timestamp or the ledger chain head recorded at arrival. The existing [sled predicate](../../../crates/op-plugins/src/state_plugins/identity_sled.rs) and [session checks](../../../crates/op-grpc-bridge/src/sid1_checks.rs) remain authoritative. A valid anchor alone does not establish an active route.
- **Local desktop integration component** means the part of the Linux session that enforces local permission, observes supported apps and performs admitted actions on that user's session bus. This describes a responsibility and does not prescribe a separate daemon.
- **Target reference** means an opaque reference to one app instance within one admitted identity and graphical session. It expires with that association or instance and conveys no authority by itself.
- **Authorized administrator** means an identity currently granted the requested backend operation on the specific resource. A **desktop-only user** has local app permissions and no backend administration grants. Neither a Linux account name nor a role label grants access.
- **Stale** means an observation no longer covers the current resource or session, has been superseded or predates a change or disconnect for which no fresh read has succeeded.
- **Disruptive** means an operation that can interrupt service, change backend availability or alter or discard user work. Both backend start and stop count. Opening, activating, pausing and resuming a local player are reversible pilot actions.

