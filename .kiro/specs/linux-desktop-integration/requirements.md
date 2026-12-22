# Linux desktop integration — V1 requirements

**Status** — Draft for owner review. Spec ID `linux-desktop-integration`.

## Introduction

### Objective

I use 3tched chat on my Gnoppix desktop. When I ask “Pause my player,” the player in front of me pauses. I can resume it myself and ask the chatbot what it is doing. Its answer reflects the change I made locally. I can keep using my desktop when the connection drops.

From the same Linux session I can ask “Is my backend service running?”, inspect an authorized service, start it if permitted and see whether its process started. I can distinguish a change on the backend from a change to an application on my desktop before I act.

The container is my identity. The desktop is where I see and use my applications. The pilot runs XFCE and the applications on a separate Gnoppix VPS, with the identity container and 3tched backend on antix1. The same contract must work on a physical Linux installation. A remote console used to present the VPS is outside 3tched.

### Scope and relationship to existing work

[Container chat](../container-chat/requirements.md) on Linux supports two independently authorized workflows. I can operate local applications and administer the 3tched backend through my identity's existing sealed operations. Backend administration remains usable with native application control disabled. [Browser Desktop V1](../browser-desktop/requirements.md) covers a different workspace, rendered in the container and streamed to a browser. Its policy, grants and lifecycle remain unchanged. Neither feature requires the other.

Proposed pilot assumptions for review are one active desktop session per identity and a media player with native D-Bus controls as the first application. The player name and available actions must come from the running desktop. These are acceptance examples, not evidence that a specific package or grant is installed.

Local Linux administration remains under the machine owner's control. I can administer the backend without local `sudo` rights and use `sudo` independently on my Linux machine without granting the chatbot administrative access.

### Outside V1

Shared desktops, simultaneous control of multiple devices, general shell access, arbitrary input injection, file synchronization and remote display transport are separate features. Backend service management excludes forced stops, enablement, changing installed definitions and application readiness or health checks. The pilot requires neither installation on the owner's laptop nor changes to the existing Gnoppix identity container's graphics configuration.

### Terms

- **Unanchored** means the committed identity sled lacks a session origin, a nonzero arrival timestamp or the ledger chain head recorded at arrival. The existing [sled predicate](../../../crates/op-plugins/src/state_plugins/identity_sled.rs) and [session checks](../../../crates/op-grpc-bridge/src/sid1_checks.rs) remain authoritative. A valid anchor alone does not establish an active route.
- **Local desktop integration component** means the part of the Linux session that enforces local permission, observes supported apps and performs admitted actions on that user's session bus. This describes a responsibility and does not prescribe a separate daemon.
- **Target reference** means an opaque reference to one app instance within one admitted identity and graphical session. It expires with that association or instance and conveys no authority by itself.
- **Authorized administrator** means an identity currently granted the requested backend operation on the specific resource. A **desktop-only user** has local app permissions and no backend administration grants. Neither a Linux account name nor a role label grants access.
- **Stale** means an observation no longer covers the current resource or session, has been superseded or predates a change or disconnect for which no fresh read has succeeded.
- **Disruptive** means an operation that can interrupt service, change backend availability or alter or discard user work. Both backend start and stop count. Opening, activating, pausing and resuming a local player are reversible pilot actions.

## Requirements

### 1. Reach my existing identity

**User story** — I want to open chat on Linux and continue using my existing identity, memory and permissions.

1.1 WHEN login has already verified the WireGuard identity, the existing route SHALL use the committed identity sled binding to reach the one corresponding container. The mounted [`tls.login` read](../../../crates/op-plugins/src/state_plugins/tls.rs) SHALL return `TlsHandoff` identifying the original sealed browser stream by plugin, stream and schema hash. The handoff SHALL NOT select the route, authenticate a desktop or serve as a credential. Desktop integration SHALL NOT add another sign-in, mint credentials or create another identity.

1.2 IF the binding is missing, inactive, expired, unanchored or ambiguous, the system SHALL deny access. It SHALL NOT choose a container from a hostname, IP address, port, desktop username, display, mount path or model-supplied argument.

1.3 WHEN I open chat, the Linux browser SHALL render the existing container-delivered UI locally. Chat SHALL work without starting a graphical session in the container, opening a desktop viewer or enabling native app control.

### 2. Limit control to my current desktop

**User story** — I want to know when the chatbot can act on this desktop and be able to stop it without closing my apps.

2.1 WHEN the Linux desktop connects, the system SHALL use the authenticated WireGuard peer and its existing verified login bound to the committed sled session. The Linux client SHALL validate the identity door's TLS certificate against its trusted issuer and expected server name. All desktop requests, results and session bindings SHALL travel over this authenticated, encrypted path. IF either peer cannot be authenticated, TLS validation fails or the association cannot be tied to the same admitted session, the system SHALL reject the association without plaintext fallback or a second identity challenge.

2.2 WHEN I first use native integration, access SHALL default to off. The local component SHALL allow only the owner acting locally in the active, unlocked Linux graphical session to enable inspection or control. It SHALL establish session ownership from the operating system's session and bus credentials and require explicit consent for that identity and session. A matching username, reachable bus, remote chat instruction or open browser alone SHALL confer no permission.

2.3 WHEN I inspect desktop access, chat SHALL show whether access is off, unavailable, inspection only or controllable, according to the intersection of local consent and current sealed grants. A streamed workspace grant SHALL NOT confer native app access.

2.4 WHEN I disable native access locally or through my identity's controls, the initiating side SHALL block new app reads and effects immediately, invalidate target references and revoke the association on both sides. IF disconnected, each side SHALL deny operations without a live authorized association, and the revocation SHALL take precedence on reconnect. The UI SHALL distinguish pending remote acknowledgement from confirmed revocation.

2.5 WHILE access is disabled, both sides SHALL keep it disabled across reconnects, session changes and restarts until the owner explicitly re-enables it locally under 2.2 and the backend accepts a fresh association under current grants. Backend administration and chat SHALL remain available under their own permissions.

2.6 IF two sessions could be the target, the system SHALL refuse the action without displacing either session or letting the model choose a machine. An existing valid association SHALL NOT silently move when another desktop connects.

2.7 WHEN I log out, lock the desktop, switch local users, disconnect or lose authorization, the system SHALL stop dispatching actions to that session and invalidate outstanding target references. Unlock or reconnection SHALL require a current permitted association before fresh requests. A different graphical session SHALL require fresh local consent. My applications and unsaved work SHALL remain under local control.

### 3. Discover what I can do

**User story** — I want the chatbot to offer actions that work on my desktop and explain when an action is unavailable.

3.1 WHEN I ask which applications the chatbot can operate, it SHALL return only supported applications and actions allowed by both the identity's current capabilities and the local session. An installed application may be launchable without being running. A running application may permit inspection without permitting changes.

3.2 WHEN chat discovers an operation, its typed arguments, results and errors SHALL come from the sealed plugin schema exposed through the identity container's `/run/mounts/3tchedFS` namespace. The UI and model SHALL NOT maintain separate method definitions. Local D-Bus discovery SHALL NOT make an arbitrary bus member callable.

3.3 IF an application exits, restarts or loses a supported action after discovery, an old reference SHALL NOT control its replacement. IF several instances match a request, chat SHALL request clarification using only permitted information before acting.

### 4. Operate the application in front of me

**User story** — I want to open an application, act on it and see the result on my actual Linux desktop while retaining keyboard and mouse control.

4.1 WHEN I ask to open a supported application, the authorized action SHALL launch it in my active Linux session or activate the identified existing instance. The action SHALL NOT launch a copy on the backend host, in the identity container or in a hidden desktop. IF activation cannot be confirmed, chat SHALL distinguish that from a confirmed launch.

4.2 WHEN I ask for a supported action on a running application, the operation SHALL use the application's typed local D-Bus interface in that session. For the pilot, I SHALL be able to read playback state, pause playing media and resume paused media. Asking to pause an already paused player SHALL leave it paused.

4.3 WHEN I change application state myself and then ask about it, chat SHALL report the current observed state. IF the application cannot supply the requested state, chat SHALL say what is unknown. A previous command or model prediction SHALL NOT serve as an observation.

4.4 WHILE the desktop is connected, the Linux desktop and native apps SHALL render and process input locally. The integration SHALL require no screen frames, input replay, desktop video stream or extra VM per identity. Ordinary local interactions SHALL NOT depend on a network round trip.

4.5 WHEN chat or a rendered control proposes an action, it SHALL identify the local or backend scope and target before dispatch. An explicit, unambiguous user request for a permitted reversible local action SHALL suffice without a second prompt. IF scope, instance or intent is unclear, the system SHALL ask for clarification and take no action. Any supported disruptive action SHALL follow 7.4. Confirmation SHALL NOT enable an unsupported action.

4.6 IF the local session bus is missing or inaccessible, native operations SHALL report desktop unavailable without trying the system bus or another user's bus. IF no supported player is installed, chat SHALL report unsupported. IF none is running, a playback request SHALL report no active player without launching one. IF multiple players match, 3.3 SHALL apply.

### 5. Preserve the existing D-Bus and execution boundary

**User story** — I want desktop actions to have the same permission checks and accountability as my other 3tched operations.

5.1 WHEN the chatbot requests an action, it SHALL use the identity's mounted `operations/<plugin>/<method>/call` contract. The call SHALL enter the door's `Runtime::call` as that identity under the admitted chat turn, pass existing JEV and capability checks and reach tracker `Running` before any desktop effect. The identity container owns the call. Only the authorized local application effect occurs on the Linux desktop.

5.2 IF a native app action lacks a grant, local permission, a current session or a valid typed argument, it SHALL fail before the effect. The system SHALL NOT substitute Malkovich, a host identity, SSH, a shell command, simulated keystrokes or an unrestricted D-Bus call. The desktop SHALL NOT expose its session bus over the network or add a second public control endpoint.

5.3 WHEN an application responds, the bridge SHALL correlate the outcome with the original operation and session. Chat SHALL report success only after the bridge receipt and evidence of the requested result agree. A completed FUSE write, accepted dispatch or connection alone SHALL NOT count as success.

5.4 WHEN a result changes projected state, MutationEngine SHALL commit the authoritative result to identity-scoped SHM before notifying subscribers. A local change observed on a later read SHALL supersede an earlier value. A disconnected desktop SHALL NOT be presented as live.

### 6. Recover safely and protect my work

**User story** — I want a clear answer when communication fails, without duplicate actions or exposure of private activity.

6.1 IF the desktop is offline before dispatch, chat SHALL report that it is unavailable and SHALL NOT queue the request. IF an app reply times out or the connection fails after dispatch, the system SHALL end the wait at the operation deadline. An unanswered read SHALL report unavailable. A mutation without a conclusive receipt SHALL report `outcome_unknown` with the original operation reference where available. A missing, mismatched or inconclusive receipt SHALL NOT be converted to success or a definite failure. The system SHALL NOT automatically retry an uncertain effect or repeat an effect on duplicate delivery.

6.2 WHEN the connection returns, the system SHALL refresh availability and observe current app state before reporting recovery. A delayed result from an earlier session SHALL NOT update the new session. Disconnecting chat SHALL NOT terminate the desktop, log out the Linux user or discard local work.

6.3 WHEN chat cannot complete a request, it SHALL give a visible explanation that distinguishes denial, unavailable desktop, unsupported action, ambiguous target and unknown outcome without exposing another user's activity. A failed operation SHALL NOT produce an empty chat turn or a false success message.

6.4 The system SHALL limit observations to the authorized app and requested fields. Desktop integration SHALL NOT collect screen content, keystrokes, clipboard contents, document contents, private window titles or media paths. Logs and receipts SHALL contain only permitted operation metadata. Personal-mode exclusions from the ledger and vectorization SHALL continue to apply.

### 7. Administer the 3tched backend from Linux

**User story** — As an authorized administrator on Linux, I want to inspect and manage the backend from chat and its rendered controls without opening a separate host shell.

7.1 WHEN I open backend administration or ask about service state, chat and the schema-driven UI SHALL show only the backend scope, resources, current observations and available actions permitted to my identity. This SHALL work while native access is off or the local desktop integration component is absent. Local Linux administrator privileges SHALL confer no backend authority.

7.2 WHEN I inspect an authorized resource, I SHALL be able to review its committed state, available diagnostics and permitted operation outcomes. This includes services, identity containers, plugin availability and configuration where exposed through my mounted namespace. Missing or stale observations SHALL be identified as unavailable or stale. Secret values, credentials and other identities' private state SHALL remain undisclosed.

7.3 The pilot SHALL add a sealed, read-only `service.inspect` method and independent `cap.service.lifecycle.inspect@v1` capability to the [service plugin schema](../../../crates/op-plugins/src/state_plugins/service.rs). Both are new requirements. The method SHALL accept a validated service name within the admitted backend scope, have no lifecycle effect and return the matching typed [`ServiceStatus`](../../../crates/op-plugins/src/state_plugins/service/methods.rs) with observed active state, substate and optional process ID and uptime. The provider's `Status` member is internal. Chat and rendered controls SHALL discover and call the sealed read through 3tchedFS. Inspection SHALL NOT imply mutation authority or vice versa.

7.4 WHEN a user requests a disruptive action through chat or a rendered control, the system SHALL present the exact scope, target, operation, effective arguments and expected impact and obtain an explicit one-use confirmation before dispatch. Both `service.run` and `service.shutdown` SHALL require confirmation. Inspection SHALL require no confirmation. IF the user declines, confirmation expires, the target or arguments change or the request becomes ambiguous, the system SHALL withhold execution. A changed request SHALL require fresh confirmation. Confirmation SHALL NOT override policy.

7.5 WHEN the pilot starts a backend service, it SHALL use `service.run` with no argument overrides and `cap.service.lifecycle.run@v1`. WHEN it stops a service, it SHALL use `service.shutdown` with `force=false` and `cap.service.lifecycle.shutdown@v1`. Backend admission SHALL reject `force=true` on this path before provider dispatch, including tampered requests carrying confirmation for an orderly stop. Failure or delay SHALL NOT escalate to a forced stop.

7.6 WHEN chat or a rendered control submits an administrative operation, the system SHALL use the same mounted contract and enter `Runtime::call` as the initiating identity. The bridge SHALL check the current grant, resource scope and typed inputs at execution time and commit tracker `Running` before provider dispatch. Chat actions SHALL also require an admitted turn and JEV approval. WHERE execution is delegated, the [delegation contract](../../../crates/op-plugins/src/state_plugins/execution_delegation.rs) SHALL constrain the executor to the approved scope and link the result to the original request.

7.7 IF authority is missing, revoked, expired or cannot be established from current grants, the bridge SHALL deny the request before dispatch, even after discovery or confirmation. IF a target is outside the permitted scope, the response SHALL NOT disclose whether it exists. IF an authorized lookup finds no such service, the system SHALL report unknown service and SHALL NOT create, enable or operate on a substitute. Invalid requests SHALL fail without effects. The client SHALL NOT fall back to a host shell, direct provider call, Malkovich's authority or a similarly named local service.

7.8 WHEN a service operation returns, chat and the UI SHALL show its permitted operation reference and bridge receipt outcome. A supervisor acknowledgement alone SHALL mean accepted only. Reporting a successful start or stop SHALL require a matching successful receipt and a current observation of the requested process state for that same service. IF the state differs, the system SHALL show the actual permitted observation. IF inspection authority is absent or revoked, the system SHALL withhold process details, including those embedded in a mutation result, and mark the state unconfirmed. The pilot SHALL NOT infer application readiness or health from process state.

7.9 IF the supervisor rejects a start or stop or a conclusive receipt reports failure, the system SHALL show a permitted failure reason and any authorized last confirmed state with its freshness. IF a timeout or interrupted response leaves the effect uncertain, the system SHALL report `outcome_unknown` with the original operation reference where available. IF a read fails or status is missing, the UI SHALL mark process state unconfirmed. On reconnect the system SHALL reconcile the original receipt and refresh state under current permissions without replay. An observed state change alone SHALL NOT establish which operation caused it.

7.10 WHEN reporting administrative outcomes, chat and rendered controls SHALL distinguish denial, invalid input, unknown service, failure and uncertainty without an empty response. Receipts SHALL be scoped to the requester and linked to the operation, target and delegated result where applicable. A pre-admission denial SHALL NOT fabricate a completion receipt. Only permitted metadata SHALL enter logs and receipts. Personal-mode calls and private content SHALL remain excluded from the shared ledger and vectorization under the existing tracker policy.

### 8. Keep local sudo under Linux control

**User story** — I want to keep my normal Linux administration workflow without giving a remote request, model or desktop integration my ability to become root.

8.1 WHERE the Linux installation provides `sudo`, the machine administrator SHALL retain control of its users, groups, permitted commands, authentication rules, authorization lifetime and revocation through the local OS policy. Installation, login, reconnection and removal of the desktop integration SHALL leave that policy unchanged. The integration SHALL NOT require `sudo` to be installed, add users to privileged groups, install `sudoers` rules or create passwordless exceptions.

8.2 WHEN the local component starts or accepts a request, it SHALL operate as the unprivileged graphical session owner. IF running as root, under an elevated launcher or with privileges exceeding the required user session, it SHALL refuse native integration and explain how to reopen it as the ordinary user. A user's eligibility to run `sudo` SHALL NOT by itself block ordinary desktop use.

8.3 IF a requested local operation requires elevated privileges, chat and rendered controls SHALL identify the local target, explain that local administration is required and stop before dispatching the privileged action. The component SHALL NOT invoke `sudo`, `su`, `pkexec`, a privileged helper, an administrative D-Bus interface or a terminal on the user's behalf to obtain elevation. It SHALL NOT reuse a cached authorization, a passwordless rule, an already elevated app or an open root shell. Neither chat confirmation nor a backend grant can override this rule.

8.4 WHEN I choose to perform a privileged task independently, I SHALL initiate it through my own trusted Linux terminal or OS administration tool. The OS alone SHALL handle any authentication prompt, policy decision, timeout, revocation and local audit record. The integration SHALL NOT request, read, relay or retain passwords, authentication responses, cached authorization records or terminal input.

8.5 WHEN a local elevation request is refused, the result SHALL distinguish local elevation required from backend permission denied. An admitted request SHALL follow the existing receipt and privacy rules. Manual work SHALL NOT resume a refused request, produce a 3tched success receipt or count as a delegated execution. A fresh authorized, unprivileged observation MAY report the resulting state without attributing the change to 3tched.

8.6 WHILE I administer the backend, the system SHALL use only the authority in Requirement 7. A local `sudo` grant, successful authentication, expiry or revocation SHALL have no effect on backend grants. A backend administrator SHALL gain no right to change local OS policy. V1 excludes chatbot-driven local elevation, including management of `sudo` policy.

## Acceptance scenarios

Use a separately installed Gnoppix XFCE session and an existing authorized identity. For playback, the demonstrator chooses a local sample in the player. No media transfer is required.

| Scenario | Evidence required for acceptance |
|---|---|
| Open chat with desktop access disabled | Chat renders on Gnoppix. A request to control an app produces no desktop effect. |
| Open the supported player and pause the sample | The visible player in the same XFCE session pauses. The receipt and observed playback state agree. A second pause leaves it paused. |
| Resume locally, ask for status, then pause and resume through chat | Chat observes the manual change. Both subsequent actions affect that same player and have distinct receipts. |
| Use a read-only grant, then try another identity's app reference | Permitted status works. Both unauthorized control and cross-identity discovery fail without leaking app data. |
| Lock the session or replace the player between discovery and dispatch | The old reference cannot cause an effect. A fresh authorized request can succeed after rediscovery. |
| Disconnect during an action and reconnect | Local input continues. An uncertain action is never replayed. A fresh read reconciles state without claiming an unconfirmed receipt. |
| Present an untrusted door certificate, a different peer or a stale login binding | Association fails before app discovery. No plaintext fallback, second login or alternate target appears. |
| Disable locally while disconnected, then reconnect and restart. Repeat with backend disablement | Neither side resumes native access automatically. Only fresh local owner consent plus current backend authorization restores access. Backend administration remains usable. |
| Remove access to the session bus, then restore it and try an absent player, an installed but inactive player and two matching active players | The response distinguishes an unavailable desktop, unsupported app, no active instance and a request to choose between permitted players. No substitution or unsolicited launch occurs. |
| Ask to start an ambiguous local or backend target, then pause one explicitly identified local player | Ambiguity causes no effect. The reversible local action identifies its scope and needs no extra confirmation. |
| Let an app reply time out and withhold the receipt | Chat reports uncertainty with the operation reference. Later state alone does not establish success. No replay occurs. |
| Inspect the backend on Gnoppix with native access off | An inspection-only administrator can use `service.inspect` in chat and the rendered view but cannot start or stop services. A desktop-only user cannot enumerate protected resources. |
| Request start and orderly stop of a designated noncritical backend service from both chat and rendered controls | Each requires its own confirmation. Each completed change has a distinct receipt and matching process observation. A similarly named local process stays untouched. A running process is never labelled healthy. |
| Cancel a start, revoke a stop grant after confirmation, then submit a forced variant of a confirmed orderly stop with a valid shutdown grant | Each attempt is blocked before dispatch, including the forced variant submitted outside the UI. |
| Look up a nonexistent service in scope and a protected service outside scope | The first reports unknown service. The second discloses no existence information. Neither service is changed. |
| Authorize a start without inspection authority | The permitted receipt is visible. Process details remain private even if the provider returns status. The UI leaves process state unconfirmed. |
| Reject a start or stop, then accept one with missing or contradictory status | The first is a visible failure. The second preserves the receipt outcome and shows unconfirmed or differing process state. |
| Disconnect after submitting an administrative change in Personal mode | The original receipt and state are reconciled under current grants, or uncertainty remains visible. No duplicate action, shared ledger entry or vectorization occurs. |
| Use an ordinary Linux account without `sudo` and an identity permitted to inspect a backend service | Local player control and authorized backend inspection work without a local elevation prompt. |
| Request a privileged local change from chat and a rendered control with a valid `sudo` timestamp or a passwordless rule | Both stop before elevation. No prompt, command, credential capture, policy change or privileged effect occurs. The refusal identifies the Linux machine. |
| Start the local component as root, then as an ordinary user eligible for `sudo` | The elevated instance refuses native access. The ordinary instance can use permitted session actions without inheriting root access. |
| Complete a local task independently, let local authorization expire and reconnect | No refused action is replayed or credited to 3tched. Backend rights remain unchanged. A desktop-only identity still cannot administer backend services. |
| Repeat on a physical Linux desktop in a later trial | The same identity and typed operations work without a VPS-specific selector or a change to backend policy. |

## Engineering boundaries

- Follow [the repository contract](../../../AGENTS.md) and [identity chat requirement 34](../identity-chat-interface/requirements.md). Keep plugin declarations in `crates/op-plugins/src/state_plugins/`, admission in `crates/op-grpc-bridge/` and the existing mounted projection in `crates/_3tched-fs/`. Use the existing SvelteKit, Vite and json-render catalog for any new UI. Preserve `threetched` unchanged.
- Follow the typed Rust input pattern in [the desktop plugin](../../../crates/op-plugins/src/state_plugins/browser_desktop.rs), including `#[serde(deny_unknown_fields)]`. Derive the target from trusted context. Reuse an existing sealed method only where its scope and semantics match. Plugin ownership and the private transport to the local session belong in design review.
- Keep Rust authorization, scoping and retry tests alongside their owning modules. Exercise real application behavior in the pilot. Existing tracker coverage can be run on request with `cargo test --locked --target x86_64-unknown-linux-gnu -p op-grpc-bridge --lib tracker_hub_tests`. That check alone cannot establish desktop behavior.
- Development releases use `./dev-release.sh --apply` on antix1. This draft authorizes no release, grant changes, guest installation, new identity or tests.

## Owner review

The proposed pilot uses one active desktop per identity, a media player for local control and a designated noncritical backend service for administration. Local elevation stays in the user's own Linux tools. Which of these choices should change before design?
