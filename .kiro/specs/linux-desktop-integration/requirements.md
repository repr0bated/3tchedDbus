# Linux desktop integration — V1 requirements

**Status** — Requirements approved by the owner on 2026-12-22 at `79ed1d1430`. Spec ID `linux-desktop-integration`.

## Introduction

### Objective

I use 3tched chat on my Gnoppix desktop. When I ask “Pause my player,” the player in front of me pauses. I can resume it myself and ask the chatbot what it is doing. Its answer reflects the change I made locally. I can keep using my desktop when the connection drops.

From the same Linux session I can ask “Is my backend service running?”, inspect an authorized service, start it if permitted and see whether its process started. I can distinguish a change on the backend from a change to an application on my desktop before I act.

The container is my identity. The desktop is where I see and use my applications. The first demonstration runs XFCE and the applications on a separate Gnoppix VPS, with the identity container and 3tched backend on antix1. The integration uses Linux session and service interfaces so the same workflow can be tried later on a physical installation. V1 governs privileged changes inside the running OS.

### Scope and relationship to existing work

Native Linux is the proposed primary desktop path, with Gnoppix XFCE first. [Browser Desktop V1](../browser-desktop/requirements.md) remains a secondary option for an identity that needs a streamed guest workspace. The native path requires no per-identity guest display, capture or encoder. It makes no capacity claim about the backend or the user's Linux machine.

The proposed delivery order separates browser access from local integration. Neither stage by itself establishes management of the Linux machine.

1. Open [container chat](../container-chat/requirements.md) and administer the backend from a Linux browser without a native agent. The first pilot check is a real chat turn from the Gnoppix browser through the identity door. This has not been demonstrated on the separate VPS.
2. Enable native app control with the desktop user's consent and the sealed player methods. Keep one active **native** session per identity. An independently authorized streamed workspace may coexist.

[Browser Desktop tasks 22–38](../browser-desktop/tasks.md) remain on that project's list. Defer their delivery until after the native pilot unless the owner reprioritizes them. They are neither prerequisites nor acceptance criteria for this feature.

### Where an operation executes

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

### Pilot setup

- **`gnoppix-demo` is the non-subsidiary human identity for the pilot.** Its one container is the requesting identity for chat, native control and authorized host administration. Subsidiary workflows are outside the demo. No second identity, role switch or borrowed control-plane authority is required.
- `gnoppix-dev` is the proposed label for the separate XFCE machine. Use the existing WireGuard and Decoy login, then open `https://my.perspective.3tched.com/`. The committed sled must resolve to the one active, anchored demo container on antix1. Neither label selects a route. Record redacted evidence of the committed binding, non-subsidiary admission and a successful chat turn. If the records indicate subsidiary scope or are inconsistent, report a pilot setup mismatch. Do not change the identity or bypass admission.
- For positive host acceptance, `gnoppix-demo` must hold the host resource grant for `antix1` and `op-desktop-pilot` plus the applicable method grants under 7.1b. This defines the required setup. The current binding, grants and route have not been verified on the live system.
- Use an installed MPRIS player with a locally chosen sample and a second supported instance for ambiguity cases. For isolation cases use a second, separately authorized test identity with its own session. Supply only an opaque reference from the first session to the second. Never copy credentials or act as another user.
- Reserve `op-desktop-pilot` as a proposed noncritical host runit test service in an isolated pilot environment. It must have no production dependents and an approved installed definition. If it is absent, mark lifecycle acceptance blocked. Do not select a live service as a replacement.

**Managed installation precondition.** The pilot hardens the existing standalone `gnoppix-dev` installation in place. It must exclude unrestricted passwordless sudo and equivalent independent elevation paths for the desktop user. The [Browser Desktop sudo rule](../../../deploy/workspace-desktop/gnoppix-sudoers) is installed by the [streamed guest overlay](../../../deploy/workspace-desktop/stage-agent.sh) and stays scoped to that guest. Do not apply the overlay to the standalone pilot. If an equivalent rule exists on the standalone machine, managed acceptance is blocked until a separately authorized policy change disables it and the effective policy passes the denial scenarios. This specification grants no permission to alter either installation.

**V1 governance covers the running Linux installation.** If the desktop user can repeat a denied system change through another privilege path inside that OS, it fails Requirement 8. Chat and permitted backend administration remain usable from an unmanaged installation.

### Outside V1

Shared desktops, simultaneous control of multiple devices, general shell access, arbitrary input injection, file synchronization and remote display transport are separate features. Backend service management excludes forced stops, enablement, changing installed definitions and application readiness or health checks. The pilot requires neither installation on the owner's laptop nor changes to the existing Gnoppix identity container's graphics configuration.

### Future development

Physical machine trials, Secure Boot and signing-key management, TPM-backed disk encryption, firmware and bootloader restrictions, external boot controls, measured boot, remote attestation and separate recovery-custodian policies are outside V1. The pilot assumes a trusted installation at startup. It makes no claim to detect or prevent offline disk changes, provider rescue access or replacement of the OS.

### Terms

- **Unanchored** means the committed identity sled lacks a session origin, a nonzero arrival timestamp or the ledger chain head recorded at arrival. The existing [sled predicate](../../../crates/op-plugins/src/state_plugins/identity_sled.rs) and [session checks](../../../crates/op-grpc-bridge/src/sid1_checks.rs) remain authoritative. A valid anchor alone does not establish an active route.
- **Desktop agent** runs unprivileged as the graphical session user. It enforces local consent, observes supported apps and carries out admitted operations on the session bus.
- **Desktop connector** runs under a separate, confined, non-interactive service account. It verifies the agent and its session over a private local D-Bus handoff and owns the outbound app connection. It cannot grant consent or operate the player. The optional `op-desktop-agent` package includes both processes; neither is a separate 3tched identity.
- **Target reference** means an opaque reference to one app instance within one admitted identity and graphical session. It expires with that association or instance and conveys no authority by itself.
- **Authorized administrator** means an identity currently granted the requested backend operation on the specific resource. A **desktop-only user** has local app permissions and no backend administration grants. Neither a Linux account name nor a role label grants access.
- **Stale** means an observation no longer covers the current resource or session, has been superseded or predates a change or disconnect for which no fresh read has succeeded.
- **Disruptive** means an operation that can interrupt service, change backend availability or alter or discard user work. Both backend start and stop and all privileged local changes count. Opening, activating, pausing and resuming a local player are reversible pilot actions.
- **Managed Linux** means the installed OS enforces 3tched decisions for user-initiated changes requiring system privileges. **Unmanaged** means enforcement is absent, unverified or lost. Ordinary user-level settings and application data remain under the user's control.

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

2.3 WHEN I inspect desktop access, chat SHALL show whether native access is off, unavailable, inspection only or controllable, according to the intersection of local consent and current sealed grants.

2.3a WHEN displaying or confirming a target, chat and rendered controls SHALL distinguish **Local Linux desktop**, **Local Linux system**, **Streamed guest desktop**, **Guest service** and **Backend host**. IF more than one permitted scope matches, chat SHALL clarify before acting. A native action SHALL never target the guest workspace. Streamed input SHALL never reach the native desktop, including after disconnect or loss of permission.

2.3b The new native capabilities SHALL be `cap.desktop.native.read@v1` for inspection and `cap.desktop.native.control@v1` for app effects. Control requires both grants in the pilot so the result can be observed. Neither native grant SHALL confer [streamed view, start, control or configure](../../../crates/op-plugins/src/state_plugins/browser_desktop.rs). No combination of streamed grants SHALL confer native inspection or control.

2.4 WHEN I disable native access locally or through my identity's controls, the initiating side SHALL immediately block new native reads and effects and invalidate native target references.

2.4a WHEN either side initiates disablement, it SHALL revoke the native association and propagate the decision to its peer.

2.4b IF either side loses the live association, it SHALL deny native operations until both sides reconcile access, giving revocation precedence on reconnect.

2.4c WHILE revocation awaits the other side's acknowledgement, the UI SHALL show pending revocation rather than confirmed disablement on both sides.

2.5 WHILE access is disabled, both sides SHALL keep it disabled across reconnects, session changes and restarts until the owner explicitly re-enables it locally under 2.2 and the backend accepts a fresh association under current grants. Backend administration and chat SHALL remain available under their own permissions.

2.6 IF two sessions could be the target, the system SHALL refuse the action without displacing either session or letting the model choose a machine. An existing valid association SHALL NOT silently move when another desktop connects.

2.7 WHEN I log out, lock the desktop, switch local users, disconnect or lose authorization, the system SHALL stop dispatching actions to that session and invalidate outstanding target references. Unlock or reconnection SHALL require a current permitted association before fresh requests. A different graphical session SHALL require fresh local consent. My applications and unsaved work SHALL remain under local control.

2.8 WHEN establishing or maintaining a session, the agent SHALL use the Linux machine's own `org.freedesktop.login1` session owner, active state, lock and removal evidence. IF that evidence is missing, ambiguous or lost, the agent SHALL block native control. Where the user bus spans multiple sessions, matching the UID alone is insufficient to identify the player session.

2.9 WHEN establishing native app access, only the desktop connector SHALL open the outbound TLS connection through the existing authenticated identity path. The agent SHALL exchange app requests and results with the connector only through the verified local D-Bus handoff. Neither process SHALL mint identity credentials, expose a network listener or forward a generic bus. The pair SHALL handle at most one admitted operation at a time per association and return busy for an overlapping request. Disabling access SHALL end the app association without closing the user's apps, disabling backend administration or relaxing local privilege enforcement. While disabled, the connector MAY connect solely to reconcile revocation and acknowledgements under 2.4a–c; this SHALL NOT restore app access.

2.10 The integration SHALL keep the three session buses separate.

| Bus | Permitted use |
|---|---|
| Identity container's [governed session bus](../../../crates/op-plugins/src/state_plugins/session_bus.rs) on antix1 | Existing identity-scoped observations through `session_bus` |
| Streamed guest's graphical user bus | Browser Desktop workspace and portal operations only |
| Linux desktop user's session bus on the client machine | Native player discovery and control only within the verified local session |

Local `login1` observations use the Linux machine's system bus solely for session evidence. It is never a substitute player bus.

### 3. Discover what I can do

**User story** — I want the chatbot to offer actions that work on my desktop and explain when an action is unavailable.

3.1 WHEN I ask which applications the chatbot can operate, it SHALL return only supported applications and actions allowed by both the identity's current capabilities and the local session. An installed application may be launchable without being running. A running application may permit inspection without permitting changes.

3.2 WHEN chat discovers an operation, its typed arguments, results and errors SHALL come from the sealed plugin schema exposed through the identity container's `/run/mounts/3tchedFS` namespace. The UI and model SHALL NOT maintain separate method definitions. Local D-Bus discovery SHALL NOT make an arbitrary bus member callable.

3.3 IF an application exits, restarts or loses a supported action after discovery, an old reference SHALL NOT control its replacement. IF several instances match a request, chat SHALL request clarification using only permitted information before acting.

3.4 The pilot SHALL declare a `media_player` plugin in `state_plugins/` with the following fixed typed operations. Runtime discovery may only narrow this set according to grants, consent, trusted installed applications and current peer capabilities. The proposed names below belong to the sealed contract. The desktop agent does not define another schema.

| Operation | Typed target and result | Authority |
|---|---|---|
| `list` | No target. Return permitted application choices and current instance references with available actions. | Native read |
| `status` | One current instance. Return its playback state and permitted capability flags. | Native read |
| `pause` / `play` | One current instance. Request the corresponding playback state and report the observed result. | Native read and control |
| `raise` | One current instance that supports raising. Report the request outcome and whether activation was observed. | Native read and control |
| `launch` | One approved installed application reference. Return a fresh instance reference only after observing the expected owner. | Native read and control |

3.5 WHEN dispatching to a running player, the agent SHALL pin the verified D-Bus owner for that instance and recheck support before acting. The caller SHALL NOT supply a bus address, arbitrary member, executable, arguments, media URI or file path.

### 4. Operate the application in front of me

**User story** — I want to open an application, act on it and see the result on my actual Linux desktop while retaining keyboard and mouse control.

4.1 WHEN I ask to open a supported application, the authorized action SHALL launch it in my active Linux session or activate the identified existing instance. The action SHALL NOT launch a copy on the backend host, in the identity container or in a hidden desktop. IF activation cannot be confirmed, chat SHALL distinguish that from a confirmed launch.

4.2 WHEN I request playback control, the agent SHALL use explicit [MPRIS `Pause` or `Play`](https://specifications.freedesktop.org/mpris/latest/Player_Interface.html) and never `PlayPause`. A repeated request for the current state SHALL leave it unchanged. An uncertain reply SHALL follow 6.1 even for these explicit operations.

4.2a WHEN I ask to show a running player, the agent SHALL use [MPRIS `Raise`](https://specifications.freedesktop.org/mpris/latest/Media_Player.html) only if `CanRaise` is true. IF raising is unavailable or unconfirmed, it SHALL NOT launch a duplicate. Launching an absent player requires an explicit open request and approved local D-Bus activation independent of MPRIS.

4.3 WHEN I change application state myself and then ask about it, chat SHALL report the current observed state. IF the application cannot supply the requested state, chat SHALL say what is unknown. A previous command or model prediction SHALL NOT serve as an observation.

4.4 WHILE the desktop is connected, the Linux desktop and native apps SHALL render and process input locally. The integration SHALL require no screen frames, input replay, desktop video stream or extra VM per identity. Ordinary local interactions SHALL NOT depend on a network round trip.

4.5 WHEN chat or a rendered control proposes an action, it SHALL identify the local or backend scope and target before dispatch. An explicit, unambiguous user request for a permitted reversible, unprivileged local action SHALL suffice without a second prompt. IF scope, instance or intent is unclear, the system SHALL ask for clarification and take no action. Any supported disruptive action SHALL follow 7.4. Privileged local changes also require 8.3–8.5. Confirmation SHALL NOT enable an unsupported action.

4.6 IF the local session bus is missing or inaccessible, native operations SHALL report desktop unavailable without trying the system bus or another user's bus. IF no supported player is installed, chat SHALL report unsupported. IF none is running, a playback request SHALL report no active player without launching one. IF multiple players match, 3.3 SHALL apply.

### 5. Preserve the existing D-Bus and execution boundary

**User story** — I want desktop actions to have the same permission checks and accountability as my other 3tched operations.

5.1 WHEN the chatbot requests an action, it SHALL use the identity's mounted `operations/<plugin>/<method>/call` contract.

5.1a WHEN the door admits a chat operation, the call SHALL enter `Runtime::call` as the initiating identity under the admitted turn and pass existing JEV and capability checks.

5.1b IF the tracker has not committed `Running` for the operation, the system SHALL withhold all associated desktop effects.

5.2 IF a native app action lacks a grant, local permission, a current session or a valid typed argument, it SHALL fail before the effect.

5.2a The system SHALL NOT substitute Malkovich, a host identity, SSH, a shell command, simulated keystrokes or an unrestricted D-Bus call.

5.3 WHEN an application responds, the bridge SHALL correlate the outcome with the original operation and session. Chat SHALL report success only after the bridge receipt and evidence of the requested result agree. A completed FUSE write, accepted dispatch or connection alone SHALL NOT count as success.

5.4 WHEN a result changes projected state, MutationEngine SHALL commit the authoritative result to identity-scoped SHM before notifying subscribers. A local change observed on a later read SHALL supersede an earlier value. A disconnected desktop SHALL NOT be presented as live.

5.5 WHEN admitting a call, the bridge SHALL resolve exactly one permitted execution location before confirmation or dispatch. A user may choose a permitted action and resource. A caller-supplied host, bus address, container name, executor address or model-generated routing instruction SHALL NOT determine the destination.

5.6 WHEN dispatching an approved operation, the bridge SHALL revalidate the original location, resource, binding revision and authority. IF the destination is missing, ambiguous, stale or changed, the system SHALL deny dispatch without trying another location. Reconnecting, moving a session or matching the same service name elsewhere SHALL NOT redirect an outstanding request.

5.7 WHEN returning a result, the bridge SHALL correlate it with the original operation, execution scope and bound resource. The confirmation, permitted receipt and observed state SHALL identify the same location. Results for identically named resources in different locations SHALL remain separate. A late reply from a replaced executor SHALL NOT confirm the new resource's state.

### 6. Recover safely and protect my work

**User story** — I want a clear answer when communication fails, without duplicate actions or exposure of private activity.

6.1 IF the desktop is offline before dispatch, chat SHALL report that it is unavailable and SHALL NOT queue the request. IF an app reply times out or the connection fails after dispatch, the system SHALL end the wait at the operation deadline. An unanswered read SHALL report unavailable. A mutation without a conclusive receipt SHALL report `outcome_unknown` with the original operation reference where available. A missing, mismatched or inconclusive receipt SHALL NOT be converted to success or a definite failure. The system SHALL NOT automatically retry an uncertain effect or repeat an effect on duplicate delivery.

6.2 WHEN the connection returns, the system SHALL refresh availability and observe current app state before reporting recovery. A delayed result from an earlier session SHALL NOT update the new session. Disconnecting chat SHALL NOT terminate the desktop, log out the Linux user or discard local work.

6.3 WHEN chat cannot complete a request, it SHALL give a visible explanation that distinguishes denial, unavailable desktop, unsupported action, ambiguous target and unknown outcome without exposing another user's activity. A failed operation SHALL NOT produce an empty chat turn or a false success message.

6.4 The system SHALL limit observations to the authorized app and requested fields. Desktop integration SHALL NOT collect screen content, keystrokes, clipboard contents, document contents, private window titles or media paths. Logs and receipts SHALL contain only permitted operation metadata. Personal-mode exclusions from the ledger and vectorization SHALL continue to apply.

6.5 The agent SHALL limit MPRIS property reads to `PlaybackStatus`, `CanControl`, `CanPlay`, `CanPause` and `CanRaise`. Use a trusted application label and opaque instance reference for disambiguation. Exclude bulk property reads and `Metadata`, including track titles, artists, URLs and artwork. Discard unrelated signal fields locally before forwarding, persistence or logging.

### 7. Administer the 3tched backend from Linux

**User story** — As an authorized administrator on Linux, I want to inspect and manage the backend from chat and its rendered controls without opening a separate host shell.

7.1 WHEN I open backend administration or ask about service state, chat and the schema-driven UI SHALL show only the backend scope, resources, current observations and available actions permitted to my identity. This SHALL work while native access is off or the local desktop integration component is absent. Local Linux administrator privileges SHALL confer no backend authority.

7.1a WHERE the pilot refers to a backend service, the [platform dispatcher](../../../crates/op-grpc-bridge/src/runtime_platform.rs) SHALL use the [host runit adapter](../../../crates/op-plugins/src/state_plugins/service/methods.rs) on antix1 only for a caller with an admitted host route. The existing [subsidiary dispatch](../../../crates/op-grpc-bridge/src/runtime_guest.rs) stays guest-scoped. IF the caller resolves to a subsidiary or host scope cannot be established, the backend host action SHALL be unavailable. A missing guest binding is never permission to fall through to the host.

7.1b WHEN resolving a backend host action under 5.5, the bridge SHALL admit the host location only if the initiating identity has a valid non-subsidiary host route, the new `cap.service.host.access@v1` grant for that exact host and service, and the requested method's capability under 7.3 or 7.5–7.5a. The resource grant restricts an eligible route and cannot create one. IF any condition fails, the bridge SHALL deny the host action before confirmation without disclosing or attempting another location.

7.1c WHEN revalidating under 5.6, the bridge SHALL repeat those checks for the same requester and resource before any direct or delegated execution. Delegation cannot supply missing eligibility or grants. Design shall specify how the bridge enforces both checks alongside the existing single `required_capability` in [MethodDecl](../../../crates/op-state-store/src/plugin_schema.rs).

7.2 WHEN I inspect an authorized resource, I SHALL be able to review its committed state, available diagnostics and permitted operation outcomes. This includes services, identity containers, plugin availability and configuration where exposed through my mounted namespace. Missing or stale observations SHALL be identified as unavailable or stale. Secret values, credentials and other identities' private state SHALL remain undisclosed.

7.3 The pilot SHALL add a sealed, read-only `service.inspect` method and independent `cap.service.lifecycle.inspect@v1` capability to the [service plugin schema](../../../crates/op-plugins/src/state_plugins/service.rs). Both are new requirements. The method SHALL accept a validated service name within the admitted backend scope, have no lifecycle effect and return the matching typed [`ServiceStatus`](../../../crates/op-plugins/src/state_plugins/service/methods.rs) with observed active state, substate and optional process ID and uptime. The provider's `Status` member is internal. Chat and rendered controls SHALL discover and call the sealed read through 3tchedFS. Inspection SHALL NOT imply mutation authority or vice versa.

7.4 WHEN a user requests a disruptive action through chat or a rendered control, the system SHALL present the exact scope, target, operation, effective arguments and expected impact and obtain an explicit one-use confirmation before dispatch. Both `service.run` and `service.shutdown` SHALL require confirmation. Inspection SHALL require no confirmation. IF the user declines, confirmation expires, the target or arguments change or the request becomes ambiguous, the system SHALL withhold execution. A changed request SHALL require fresh confirmation. Confirmation SHALL NOT override policy.

7.5 WHEN the pilot starts a backend service, it SHALL use `service.run` with no argument overrides and `cap.service.lifecycle.run@v1`.

7.5a WHEN the pilot stops a service, it SHALL use `service.shutdown` with `force=false` and `cap.service.lifecycle.shutdown@v1`.

7.5b IF a request includes `force=true`, backend admission SHALL reject it before provider dispatch, including a tampered request carrying confirmation for an orderly stop.

7.5c IF an orderly stop fails or is delayed, the system SHALL NOT escalate to a forced stop.

7.6 WHEN chat or a rendered control submits an administrative operation, the system SHALL use the same mounted contract and enter `Runtime::call` as the initiating identity. The bridge SHALL check the current grant, resource scope and typed inputs at execution time and commit tracker `Running` before provider dispatch. Chat actions SHALL also require an admitted turn and JEV approval. WHERE execution is delegated, the [delegation contract](../../../crates/op-plugins/src/state_plugins/execution_delegation.rs) SHALL constrain the executor to the approved scope and link the result to the original request.

7.7 IF authority is missing, revoked, expired or cannot be established from current grants, the bridge SHALL deny the request before dispatch, even after discovery or confirmation. IF a target is outside the permitted scope, the response SHALL NOT disclose whether it exists. IF an authorized lookup finds no such service, the system SHALL report unknown service and SHALL NOT create, enable or operate on a substitute. Invalid requests SHALL fail without effects. The client SHALL NOT fall back to a host shell, direct provider call, Malkovich's authority or a similarly named local service.

7.8 WHEN a service operation returns, chat and the UI SHALL show its permitted operation reference and bridge receipt outcome. A supervisor acknowledgement alone SHALL mean accepted only. Reporting a successful start or stop SHALL require a matching successful receipt and a current observation of the requested process state for that same service. IF the state differs, the system SHALL show the actual permitted observation. IF inspection authority is absent or revoked, the system SHALL withhold process details, including those embedded in a mutation result, and mark the state unconfirmed. The pilot SHALL NOT infer application readiness or health from process state.

7.9 IF the supervisor rejects a start or stop or a conclusive receipt reports failure, the system SHALL show a permitted failure reason and any authorized last confirmed state with its freshness. IF a timeout or interrupted response leaves the effect uncertain, the system SHALL report `outcome_unknown` with the original operation reference where available. IF a read fails or status is missing, the UI SHALL mark process state unconfirmed. On reconnect the system SHALL reconcile the original receipt and refresh state under current permissions without replay. An observed state change alone SHALL NOT establish which operation caused it.

7.10 WHEN reporting administrative outcomes, chat and rendered controls SHALL distinguish denial, invalid input, unknown service, failure and uncertainty without an empty response. Receipts SHALL be scoped to the requester and linked to the operation, target and delegated result where applicable. A pre-admission denial SHALL NOT fabricate a completion receipt. Only permitted metadata SHALL enter logs and receipts. Personal-mode calls and private content SHALL remain excluded from the shared ledger and vectorization under the existing tracker policy.

### 8. Govern privileged changes on the Linux machine

**User story** — If 3tched denies me permission to change the system, opening a terminal or a graphical administration tool must not let me make that same change as root. If I have permission, I can request the specific change and see the decision and result.

8.1 WHEN reporting management status, 3tched SHALL show the scope and current enforcement state of the running OS. V1 acceptance requires the in-session denial and authorized execution scenarios below. A successful login or connected agent alone is insufficient. No hardware evidence is required.

8.2 WHILE managed, Linux SHALL deny every interactive user and application an independent path to root or equivalent system modification. This includes unrestricted or cached `sudo`, passwordless exceptions, `su`, direct root login over SSH or console, privileged groups, writable privileged service definitions and independent graphical or polkit elevation. A terminal or GUI request must enter the same governed path or be denied. Disabling the agent, logging out or rebooting SHALL NOT restore an exception.

8.3 WHEN a user requests a privileged change, the identity container SHALL admit only a sealed, typed operation through its mounted 3tchedFS and `Runtime::call`. The operation requires a current, action-specific grant for the exact Linux machine and resource. Native app control, backend administration and local Linux group membership confer no such grant. Unsupported actions SHALL be denied without a shell fallback or advice to repeat them with `sudo`.

8.3a WHEN an installation is approved for management, 3tched SHALL bind that resource to exactly one protected local executor under the existing identity's authority. The binding SHALL identify the approved installation, trusted executor, permitted resources and revision. It SHALL survive stopping or removing the optional agent and connector. Binding or replacing an executor requires a separately approved governance change. Neither the app channel, a hostname nor a self-reported machine label SHALL establish this binding.

8.3b WHEN the binding is revoked or replaced, 3tched SHALL invalidate outstanding approvals and pending dispatches for the old revision. The executor SHALL reject a decision for a different installation, executor or revision. An already dispatched effect with an uncertain result follows 6.1 and SHALL NOT be replayed on the replacement.

8.4 WHEN a privileged action is proposed, the system SHALL require the confirmation in 7.4 and a single-use 3tched policy approval bound to the initiating identity, session, managed machine, operation, resource, exact arguments and expiry. The requester cannot waive an independent approval required by policy. Changing any bound value, losing authority or reusing the approval SHALL prevent execution. Approval authorizes one task and does not sign the user in again or assign them root.

8.5 WHEN the tracker commits `Running` and current authority is established, only a protected local executor SHALL perform the approved operation with the minimum required privilege. The executor must verify the decision independently of the calling app and reject direct, stale or substituted requests. The chatbot and desktop agent SHALL remain unprivileged. No root shell, arbitrary command, reusable sudo authorization or password may be issued to them.

8.6 WHEN reporting a decision, the system SHALL distinguish local denial, backend denial, rejected approval, accepted execution and confirmed outcome. Correlate the decision, requester, target, executor, operation and receipt under the existing disclosure rules. Success requires a matching receipt and observed local state. Apply 6.1 and 7.10 to uncertain outcomes and privacy. No passwords, authentication responses or reusable approvals belong in chat, logs or receipts.

8.7 IF the door is unreachable, enforcement evidence expires or current policy cannot be established, the local guard SHALL deny new privileged changes without offline elevation, queued mutations or replay. Existing unprivileged applications remain usable. IF enforcement is lost or a bypass is discovered, 3tched SHALL withdraw managed status and privileged dispatch until enforcement is re-established.

8.8 WHEN changing enforcement policy, disabling management or removing its protection, the system SHALL require a separately authorized governance change. Uninstalling the optional desktop app integration must leave protection intact. A denied user SHALL NOT be able to grant themselves authority, replace the guard or erase the decision record.

8.9 WHEN showing a governed outcome, 3tched SHALL attribute only operations admitted and receipted through the identity container. Observing a change made outside the running OS does not establish approval.

8.10 The pilot SHALL declare the following new typed methods and capabilities in the `linux_desktop` plugin under `crates/op-plugins/src/state_plugins/`. The only privileged mutations in V1 are start and orderly stop of the approved `gnoppix-local-pilot.service` on the managed Gnoppix machine. This proposed noncritical fixture must be provisioned separately. No forced stop, enablement, arbitrary service selection or host grant reuse is permitted.

All four methods SHALL accept only a closed empty input object `{}`. The trusted binding in 8.3a supplies the installation, executor and approved unit. Reject extra fields, including a caller-supplied unit, location, command, argument list or force flag. The tracker supplies operation context and correlates approvals and receipts separately from method arguments.

| Sealed method | Required capability | Typed result |
|---|---|---|
| `linux_desktop.get_enforcement_state` | `cap.linux.desktop.governance.read@v1` | `EnforcementState` with `managed` (boolean), `evidence` (`current`, `stale` or `unavailable`) and `binding_revision` (unsigned integer) |
| `linux_desktop.inspect_service` | `cap.linux.desktop.service.inspect@v1` | `LocalServiceState` with `unit` (fixed string `gnoppix-local-pilot.service`), `active_state` and `sub_state` (strings from the local supervisor) |
| `linux_desktop.start_service` | `cap.linux.desktop.service.start@v1` | `LocalServiceAction` with `action` fixed to `start` and `disposition` fixed to `accepted` |
| `linux_desktop.stop_service` | `cap.linux.desktop.service.stop@v1` | `LocalServiceAction` with `action` fixed to `stop` and `disposition` fixed to `accepted` |

These are successful method results. Only current evidence of enforced policy permits `managed=true`. A rejected operation returns a typed error. Missing or inconclusive evidence of execution follows 6.1. An accepted mutation discloses no process details and requires separately authorized inspection for confirmation.

8.10a WHEN the approved executor acts on the Gnoppix pilot unit, it SHALL use `org.freedesktop.systemd1` on that installation's system bus. Only the protected executor may perform the privileged effect. The [existing guest adapter](../../../crates/op-plugins/src/bin/op-guest-backend/service.rs) is a reference for systemd behavior and cannot reach this machine. IF the designated supervisor or unit is absent, the operation SHALL fail without contacting antix1's runit provider or a guest supervisor.

8.10b WHEN reporting a local service change, apply the same independent read authority and process-state evidence rules as 7.8, using only the local installation's binding and grants.

## Acceptance scenarios

Use the standalone Gnoppix XFCE session and the non-subsidiary `gnoppix-demo` identity for the positive path. Use separately prepared grant profiles for denial cases. Subsidiary isolation is a separate regression case and does not require making the demo a subsidiary. For playback, the demonstrator chooses a local sample in the player. No media transfer is required.

| Scenario | Evidence required for acceptance |
|---|---|
| First open chat from the Gnoppix browser without an agent | The expected identity door serves chat and a real turn returns text or canvas. A native request produces no desktop effect. This check is independent of the proposed service read. |
| Exercise native-only and streamed-only grants separately, then both with the same app visible in each workspace | Neither grant crosses scopes. When both are available, ambiguous requests require clarification. Explicit actions affect only the named desktop. Use the streamed workspace for this coexistence case when available. |
| Lose local session evidence or the pinned player owner during an operation | Native dispatch stops. No fallback to a different bus or instance occurs. An unresolved effect is reported as uncertain. |
| Request overlapping actions and observe a player that publishes media metadata | The second request reports busy. No track metadata reaches chat, state, logs or receipts. |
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
| Inspect `op-desktop-pilot` from Gnoppix with native access off | With host resource and inspection grants only, `gnoppix-demo` can read host process state from chat and rendered controls. It cannot start or stop the service. A desktop-only user cannot enumerate protected resources. |
| Remove the host resource grant but retain the method grant, then reverse the grants | Neither grant alone permits host inspection. No service details or alternative targets are disclosed. Revocation after confirmation also blocks execution. |
| Request start and orderly stop of a designated noncritical backend service from both chat and rendered controls | Each requires its own confirmation. Each completed change has a distinct receipt and matching process observation. A similarly named local process stays untouched. A running process is never labelled healthy. |
| Cancel a start, revoke a stop grant after confirmation, then submit a forced variant of a confirmed orderly stop with a valid shutdown grant | Each attempt is blocked before dispatch, including the forced variant submitted outside the UI. |
| Look up a nonexistent service in scope and a protected service outside scope | The first reports unknown service. The second discloses no existence information. Neither service is changed. |
| Authorize a start without inspection authority | The permitted receipt is visible. Process details remain private even if the provider returns status. The UI leaves process state unconfirmed. |
| Reject a start or stop, then accept one with missing or contradictory status | The first is a visible failure. The second preserves the receipt outcome and shows unconfirmed or differing process state. |
| Disconnect after submitting an administrative change in Personal mode | The original receipt and state are reconciled under current grants, or uncertainty remains visible. No duplicate action, shared ledger entry or vectorization occurs. |
| Use a desktop-only identity, then a backend administrator without a managed Linux grant | Neither can change the protected local service. Permitted media and backend operations remain available independently. |
| Give only `cap.linux.desktop.governance.read@v1`, then only `cap.linux.desktop.service.inspect@v1`, then both | Each grant permits only its own read. With both, the guard state and fixed unit state are visible. All three profiles deny start and stop without a supervisor mutation. |
| Supply a different unit, machine, executor or force flag to a local method | Schema validation rejects the request before provider dispatch, even with valid grants for the bound unit. |
| Evaluate the standalone installation with an effective unrestricted passwordless rule | Managed acceptance fails regardless of the account name or the source of the rule. The streamed guest configuration is unchanged. |
| Try `su` and direct root login through SSH and the local OS console as the pilot user | No root session is obtained. Existing independent root access fails managed acceptance. |
| Check effective primary, supplementary and inherited group privileges, including access to privileged control sockets | No group gives the pilot user independent system modification rights. A profile that grants such access fails managed acceptance even without sudo. |
| Attempt to alter the protected service unit, drop-ins, executable or environment inputs as the pilot user | The user cannot write or replace them, directly or through writable parent directories or group permissions. A user-modifiable privileged definition fails managed acceptance. |
| Deny the local change, then attempt the same change through terminal sudo, graphical elevation and direct privileged service access | The OS prevents the change. The service state is unchanged. An existing independent root session, usable sudo timestamp or passwordless exception disqualifies the machine from managed status. |
| Authorize one local service start and then an orderly stop with separate approvals | Only the intended local process changes. Each operation has a distinct decision, receipt and matching observation. No root session is left behind. The backend fixture is unchanged. |
| Replay approval, change the machine or arguments, revoke the grant or call the executor directly | No privileged effect occurs. A one-use authorization cannot be transferred or expanded. |
| Ask “Start the pilot service” with permission for both the local and host pilot services | Chat asks which authorized service is intended before confirmation. The action, receipt and observation agree on the selected location. |
| In a separate subsidiary isolation case, use a guest service whose name matches a host service | The guest-scoped caller cannot redirect the operation to the host or learn whether the host service exists. No host effect occurs. |
| Remove the desktop agent, then replace the protected executor after confirmation | Native player access ends. The OS guard remains active. Neither executor can use the earlier approval, and a delayed response cannot update the replacement's state. |
| Disconnect the network, disable or remove the app agent, then reboot | Direct elevation remains blocked. Ordinary apps remain usable. No pending change runs on reconnect. |
| Attempt to remove enforcement as the desktop user | The running OS denies removal. Closing the desktop agent does not restore direct sudo access. |

Physical Linux portability is a later trial outside V1 acceptance. Live two-workspace interaction waits for the streamed viewer. V1 still requires grant isolation and rejection of foreign targets without a working viewer.

## Engineering boundaries

- Follow [the repository contract](../../../AGENTS.md) and [identity chat requirement 34](../identity-chat-interface/requirements.md). Keep plugin declarations in `crates/op-plugins/src/state_plugins/`, admission in `crates/op-grpc-bridge/` and the existing mounted projection in `crates/_3tched-fs/`. Use the existing SvelteKit, Vite and json-render catalog for any new UI. Preserve `threetched` unchanged.
- Follow the typed Rust input pattern in [the desktop plugin](../../../crates/op-plugins/src/state_plugins/browser_desktop.rs), including `#[serde(deny_unknown_fields)]`. Derive the target from trusted context. Reuse an existing sealed method only where its scope and semantics match.
- Share the [Browser Desktop tasks 10, 12 and 13](../browser-desktop/tasks.md) rules for immediate invalidation on authority loss, actual session ownership and a bounded handoff with a pinned peer. Reuse common checks where their assumptions hold. The guest agent relies on a guest door and a `ContainerBound` mount. The Linux client cannot assume either. Bind the connector's outbound connection to both the verified local agent session and the admitted identity login.
- Keep Rust authorization, scoping and retry tests alongside their owning modules. Exercise real application behavior in the pilot. Existing tracker coverage can be run on request with `cargo test --locked --target x86_64-unknown-linux-gnu -p op-grpc-bridge --lib tracker_hub_tests`. That check alone cannot establish desktop behavior.
- Reuse the exact-operation and single-use semantics of [task elevation](../../../crates/op-grpc-bridge/src/task_elevation.rs). Its current PAM check verifies the bridge host's root password. It does not prove authority on another Linux machine. Design must establish local OS enforcement, approval delivery and revocation. Never transfer either machine's root password or rely on the optional user agent as the enforcement boundary.
- Development releases use `./dev-release.sh --apply` on antix1. Pilot scope includes packaging, opt-in installation and removal of the agent and connector together on Gnoppix. Requirements approval authorizes no actual installation, release, grant changes, new identity or tests.

## Pilot acceptance

The Gnoppix browser route, in-session enforcement and safe service availability remain to be demonstrated for pilot acceptance.
