# Linux desktop integration — V1 requirements

**Status** — Draft for owner review. Spec ID `linux-desktop-integration`.

## Objective

I use 3tched chat on my Gnoppix desktop. When I ask “Pause my player,” the player in front of me pauses. I can resume it myself and ask the chatbot what it is doing. Its answer reflects the change I made locally. I can keep using my desktop when the connection drops.

From the same Linux session I can ask “Which backend services need attention?”, inspect an authorized service, start it if permitted and see whether it recovered. I can distinguish a change on the backend from a change to an application on my desktop before I act.

The container is my identity. The desktop is where I see and use my applications. The pilot runs XFCE and the applications on a separate Gnoppix VPS, with the identity container and 3tched backend on antix1. The same contract must work on a physical Linux installation. A remote console used to present the VPS is outside 3tched.

## Scope and relationship to existing work

[Container chat](../container-chat/requirements.md) on Linux supports two independently authorized workflows. I can operate local applications and administer the 3tched backend through my identity's existing sealed operations. Backend administration remains usable with native application control disabled. [Browser Desktop V1](../browser-desktop/requirements.md) covers a different workspace, rendered in the container and streamed to a browser. Its policy, grants and lifecycle remain unchanged. Neither feature requires the other.

Proposed pilot assumptions for review are one active desktop session per identity and a media player with native D-Bus controls as the first application. The player name and available actions must come from the running desktop. These are acceptance examples, not evidence that a specific package or grant is installed.

## Requirements

### 1. Reach my existing identity

**User story** — I want to open chat on Gnoppix and continue using my existing identity, memory and permissions.

1.1 WHEN login has already verified the WireGuard identity, the existing door SHALL use the committed identity sled binding to reach the one corresponding container and retain the original TLS handoff through [`tls.login`](../../../crates/op-plugins/src/state_plugins/tls.rs). Desktop integration SHALL NOT add another sign-in, mint credentials or create another identity.

1.2 IF the binding is missing, inactive, expired, unanchored or ambiguous, the system SHALL deny access. It SHALL NOT choose a container from a hostname, IP address, port, desktop username, display, mount path or model-supplied argument.

1.3 WHEN I open chat, the Gnoppix browser SHALL render the existing container-delivered UI locally. Chat SHALL work without starting a graphical session in the container, opening a desktop viewer or enabling native app control.

### 2. Limit control to my current desktop

**User story** — I want to know when the chatbot can act on this desktop and be able to stop it without closing my apps.

2.1 BEFORE accepting an app action, the system SHALL establish that the current identity session is authorized for this exact local graphical session. The association SHALL derive from the existing admitted session and locally permitted access. A matching username, a reachable bus or an open browser alone SHALL confer no authority.

2.2 WHEN I inspect desktop access in chat, I SHALL be able to distinguish unavailable, available for inspection only and controllable states, and disable further access from this desktop. Local desktop permission SHALL NOT expand my sealed grants. Permission to view or start a streamed workspace SHALL NOT grant native control.

2.3 IF two sessions could be the target, the system SHALL refuse the action without displacing either session or letting the model choose a machine. An existing valid association SHALL NOT silently move when another desktop connects.

2.4 WHEN I disable access, log out, lock the desktop, switch local users or lose authorization, the system SHALL stop dispatching actions to that session and invalidate outstanding target references. Unlock or reconnection SHALL require a current permitted association before accepting fresh requests. My applications and unsaved work SHALL remain under local control.

### 3. Discover what I can do

**User story** — I want the chatbot to offer actions that work on my desktop and explain when an action is unavailable.

3.1 WHEN I ask which applications the chatbot can operate, it SHALL return only supported applications and actions allowed by both the identity's current capabilities and the local session. An installed application may be launchable without being running. A running application may permit inspection without permitting changes.

3.2 WHEN chat discovers an operation, its typed arguments, results and errors SHALL come from the sealed plugin schema exposed through the identity container's `/run/mounts/3tchedFS` namespace. The UI and model SHALL NOT maintain separate method definitions. Local D-Bus discovery SHALL NOT make an arbitrary bus member callable.

3.3 IF an application exits, restarts or loses a supported action after discovery, an old reference SHALL NOT control its replacement. IF several instances match a request, chat SHALL request clarification using only permitted information before acting.

### 4. Operate the application in front of me

**User story** — I want to open an application, act on it and see the result on my actual Linux desktop while retaining keyboard and mouse control.

4.1 WHEN I ask to open a supported application, the authorized action SHALL launch it in my active Gnoppix session or activate the identified existing instance. The action SHALL NOT launch a copy on antix1, in the identity container or in a hidden desktop. IF activation cannot be confirmed, chat SHALL distinguish that from a confirmed launch.

4.2 WHEN I ask for a supported action on a running application, the operation SHALL use the application's typed local D-Bus interface in that session. For the pilot, I SHALL be able to read playback state, pause playing media and resume paused media. Asking to pause an already paused player SHALL leave it paused.

4.3 WHEN I change application state myself and then ask about it, chat SHALL report the current observed state. IF the application cannot supply the requested state, chat SHALL say what is unknown. A previous command or model prediction SHALL NOT serve as an observation.

4.4 WHILE the desktop is connected, XFCE and native apps SHALL render and process local input on Gnoppix. The integration SHALL require no screen frames, input replay, desktop video stream or extra VM per identity. Ordinary local interactions SHALL NOT depend on a network round trip.

### 5. Preserve the existing D-Bus and execution boundary

**User story** — I want desktop actions to have the same permission checks and accountability as my other 3tched operations.

5.1 WHEN the chatbot requests an action, it SHALL use the identity's mounted `operations/<plugin>/<method>/call` contract. The call SHALL enter the door's `Runtime::call` as that identity under the admitted chat turn, pass existing JEV and capability checks and reach tracker `Running` before any desktop effect. The identity container owns the call. Only the authorized local application effect occurs on Gnoppix.

5.2 IF an action lacks a grant, local permission, a current session or a valid typed argument, it SHALL fail before the effect. The system SHALL NOT substitute Malkovich, a host identity, SSH, a shell command, simulated keystrokes or an unrestricted D-Bus call. The desktop SHALL NOT expose its session bus over the network or add a second public control endpoint.

5.3 WHEN an application responds, the bridge SHALL correlate the outcome with the original operation and session. Chat SHALL report success only after the bridge receipt and evidence of the requested result agree. A completed FUSE write, accepted dispatch or connection alone SHALL NOT count as success.

5.4 WHEN a result changes projected state, MutationEngine SHALL commit the authoritative result to identity-scoped SHM before notifying subscribers. A local change observed on a later read SHALL supersede an earlier value. A disconnected desktop SHALL NOT be presented as live.

### 6. Recover safely and protect my work

**User story** — I want a clear answer when communication fails, without duplicate actions or exposure of private activity.

6.1 IF the desktop is offline before dispatch, chat SHALL report that it is unavailable and SHALL NOT queue the request for later execution. IF the connection fails after dispatch and completion is uncertain, chat SHALL report an unknown outcome and SHALL NOT automatically replay the effect. Repeating delivery of the same operation SHALL NOT repeat the effect.

6.2 WHEN the connection returns, the system SHALL refresh availability and observe current app state before reporting recovery. A delayed result from an earlier session SHALL NOT update the new session. Disconnecting chat SHALL NOT terminate the desktop, log out the Linux user or discard local work.

6.3 WHEN chat cannot complete a request, it SHALL give a visible explanation that distinguishes denial, unavailable desktop, unsupported action, ambiguous target and unknown outcome without exposing another user's activity. A failed operation SHALL NOT produce an empty chat turn or a false success message.

6.4 The system SHALL limit observations to the authorized app and requested fields. Desktop integration SHALL NOT collect screen content, keystrokes, clipboard contents, document contents, private window titles or media paths. Logs and receipts SHALL contain only permitted operation metadata. Personal-mode exclusions from the ledger and vectorization SHALL continue to apply.

### 7. Administer the 3tched backend from Linux

**User story** — As an authorized administrator on Gnoppix, I want to inspect and manage the backend from chat and its rendered controls without opening a separate host shell.

7.1 WHEN I open backend administration or ask about backend health, chat and the schema-driven UI SHALL show the backend scope, resources, current state and available actions that my identity may access. This SHALL work while native app control is off or no local desktop integration component is running. Local Linux administrator privileges SHALL confer no backend authority.

7.2 WHEN I inspect an authorized resource, I SHALL be able to review its committed state, available diagnostics and permitted operation outcomes. This includes services, identity containers, plugin availability and configuration where exposed through my mounted namespace. Missing or stale observations SHALL be identified as unavailable or stale. Secret values, credentials and other identities' private state SHALL remain undisclosed.

7.3 WHEN I request a management action through chat or a rendered control, both SHALL use the same typed operations, resource limits and errors discovered through my identity's 3tchedFS. The pilot SHALL support inspecting a backend service, starting it and requesting an orderly stop with separate read and mutation authority. The [service schema](../../../crates/op-plugins/src/state_plugins/service.rs) declares `service.run` and `service.shutdown`. Discovery of either method alone SHALL NOT establish host scope, a live grant or service health.

7.4 BEFORE a disruptive operation, the UI SHALL identify the backend, affected resource, action and expected impact and obtain confirmation for that exact request. IF the target is ambiguous, has changed since confirmation or could refer to a local app instead, the system SHALL withhold the effect until the user resolves the target and confirms the current action. Confirmation SHALL NOT override policy.

7.5 WHEN an administrative request is submitted, the door SHALL retain the initiating identity, check current grants for the operation and resource, and admit it through `Runtime::call` before dispatch. Chat actions SHALL also require an admitted turn and JEV approval. WHERE execution is delegated, the existing [delegation contract](../../../crates/op-plugins/src/state_plugins/execution_delegation.rs) SHALL constrain the executor to the approved scope and link its result to the original request. The Linux client SHALL NOT assume Malkovich's authority, acquire a host credential or call a host management interface directly.

7.6 WHEN a request completes, the Linux UI SHALL show the operation reference, receipt outcome and refreshed backend state. It SHALL distinguish acceptance, a running process and confirmed service health. IF an action interrupts the connection, the UI SHALL reconcile the original operation and current state on reconnect without automatically repeating the mutation. Loss of local app control SHALL NOT redirect a backend request to a local service or vice versa.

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
| Inspect the backend on Gnoppix with local app control off | An authorized administrator sees backend service state in chat and in the rendered view. A desktop-only user cannot enumerate protected resources or trigger the same action. |
| Start and then stop a designated noncritical backend service | Each permitted change has a distinct receipt and matching observed backend state. A similarly named local process stays untouched. Cancelling a stop or revoking the grant before execution leaves the service running. |
| Disconnect after submitting an administrative change | The original outcome and current state are reconciled on return, or uncertainty remains visible. No duplicate action is issued. |
| Repeat on a physical Linux desktop in a later trial | The same identity and typed operations work without a VPS-specific selector or a change to backend policy. |

## Engineering boundaries

- Follow [the repository contract](../../../AGENTS.md) and [identity chat requirement 34](../identity-chat-interface/requirements.md). Keep plugin declarations in `crates/op-plugins/src/state_plugins/`, admission in `crates/op-grpc-bridge/` and the existing mounted projection in `crates/_3tched-fs/`. Use the existing SvelteKit, Vite and json-render catalog for any new UI. Preserve `threetched` unchanged.
- Follow the typed Rust input pattern in [the desktop plugin](../../../crates/op-plugins/src/state_plugins/browser_desktop.rs), including `#[serde(deny_unknown_fields)]`. Derive the target from trusted context. Reuse an existing sealed method only where its scope and semantics match. Plugin ownership and the private transport to the local session belong in design review.
- Keep Rust authorization, scoping and retry tests alongside their owning modules. Exercise real application behavior in the pilot. Existing tracker coverage can be run on request with `cargo test --locked --target x86_64-unknown-linux-gnu -p op-grpc-bridge --lib tracker_hub_tests`. That check alone cannot establish desktop behavior.
- Development releases use `./dev-release.sh --apply` on antix1. This draft authorizes no release, grant changes, guest installation, new identity or tests.

## Outside V1

Shared desktops, simultaneous control of multiple devices, general shell access, arbitrary input injection, file synchronization and remote display transport are separate features. The pilot does not require installing Gnoppix on the owner's laptop or changing the existing Gnoppix identity container's graphical configuration.

## Owner review

The proposed pilot uses one active desktop per identity, a media player for local control and a designated noncritical backend service for administration. Which of these choices should change before design?
